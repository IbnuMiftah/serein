package rbac

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

type subjectCtxKey struct{}

// SubjectFromContext returns the authorized Subject attached by Router, if present.
func SubjectFromContext(ctx context.Context) (Subject, bool) {
	s, ok := ctx.Value(subjectCtxKey{}).(Subject)
	return s, ok
}

// Authenticator extracts and validates the caller's credentials (e.g. Bearer JWT)
// and returns a Subject. Returning ErrUnauthenticated or any error rejects the request with 401.
type Authenticator func(r *http.Request) (Subject, error)

// Route records a registered HTTP pattern and its required permissions for introspection and tests.
type Route struct {
	Pattern     string
	Permissions []Permission
}

// Router wraps *http.ServeMux so every registered route MUST declare at least one valid
// Permission. Routes without a valid permission are rejected at registration time (deny by default).
type Router struct {
	mux    *http.ServeMux
	auth   Authenticator
	authz  *Authorizer
	routes []Route
}

// NewRouter constructs a deny-by-default Router.
func NewRouter(auth Authenticator, authz *Authorizer) *Router {
	mux := http.NewServeMux()
	// Fallback returns a generic JSON 404 envelope rather than Go's default plain text.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeAuthzError(w, http.StatusNotFound, "not_found", "Not found.")
	})
	return &Router{
		mux:   mux,
		auth:  auth,
		authz: authz,
	}
}

// Register binds pattern to h with the required permissions (any-of).
// Returns an error if pattern is empty, perms is empty, any permission is unregistered,
// or PermPublic is mixed with non-public permissions.
func (rt *Router) Register(pattern string, perms []Permission, h http.Handler) error {
	if strings.TrimSpace(pattern) == "" {
		return errors.New("rbac: route pattern cannot be empty")
	}
	if h == nil {
		return errors.New("rbac: route handler cannot be nil")
	}
	if len(perms) == 0 {
		return fmt.Errorf("rbac: route %q must declare at least one permission", pattern)
	}
	hasPublic := false
	for _, p := range perms {
		if !IsValidPermission(p) {
			return fmt.Errorf("rbac: route %q declares unknown permission %q", pattern, p)
		}
		if p == PermPublic {
			hasPublic = true
		}
	}
	if hasPublic && len(perms) > 1 {
		return fmt.Errorf("rbac: route %q cannot mix public with other permissions", pattern)
	}

	cp := make([]Permission, len(perms))
	copy(cp, perms)
	rt.routes = append(rt.routes, Route{
		Pattern:     pattern,
		Permissions: cp,
	})

	isAdminPath := isAdminPattern(pattern)
	rt.mux.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasPublic {
			h.ServeHTTP(w, r)
			return
		}
		if rt.auth == nil || rt.authz == nil {
			writeAuthzError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
			return
		}

		subj, err := rt.auth(r)
		if err != nil || subj.UserID == "" {
			writeAuthzError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
			return
		}

		if isAdminPath {
			if err := rt.authz.CheckAdminIP(r.Context(), subj, pattern); err != nil {
				writeAuthzError(w, http.StatusForbidden, "forbidden", "Access denied.")
				return
			}
		}

		roles, err := rt.authz.Authorize(r.Context(), subj, pattern, cp...)
		if err != nil {
			switch {
			case errors.Is(err, ErrUnauthenticated):
				writeAuthzError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
			case errors.Is(err, ErrForbidden):
				writeAuthzError(w, http.StatusForbidden, "forbidden", "Access denied.")
			default:
				writeAuthzError(w, http.StatusInternalServerError, "internal", "Something went wrong. Try again.")
			}
			return
		}

		subj.Roles = roles
		ctx := context.WithValue(r.Context(), subjectCtxKey{}, subj)
		h.ServeHTTP(w, r.WithContext(ctx))
	}))

	return nil
}

// MustHandle registers a route and panics on misconfiguration (startup-time invariant).
func (rt *Router) MustHandle(pattern string, perms []Permission, h http.Handler) {
	if err := rt.Register(pattern, perms, h); err != nil {
		panic(err)
	}
}

// MustHandleFunc registers a handler function and panics on misconfiguration.
func (rt *Router) MustHandleFunc(pattern string, perms []Permission, fn http.HandlerFunc) {
	rt.MustHandle(pattern, perms, fn)
}

// Routes returns a copy of all registered routes for startup/test verification.
func (rt *Router) Routes() []Route {
	out := make([]Route, len(rt.routes))
	for i, r := range rt.routes {
		cp := make([]Permission, len(r.Permissions))
		copy(cp, r.Permissions)
		out[i] = Route{Pattern: r.Pattern, Permissions: cp}
	}
	return out
}

// ServeHTTP dispatches requests through the protected mux.
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt.mux.ServeHTTP(w, r)
}

func isAdminPattern(pattern string) bool {
	// Patterns may be "GET /admin/users" or "/admin/users".
	path := pattern
	if idx := strings.IndexByte(pattern, ' '); idx >= 0 {
		path = strings.TrimSpace(pattern[idx+1:])
	}
	return path == "/admin" || strings.HasPrefix(path, "/admin/")
}

func writeAuthzError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code":    code,
		"message": msg,
	})
}
