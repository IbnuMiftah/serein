package httpx

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIP returns the client's IP address for logging, rate limiting, and audit events.
//
// Because the API is reachable only behind the Caddy reverse proxy (on loopback or an internal
// RFC 1918 / ULA Docker network), X-Forwarded-For is trusted ONLY when r.RemoteAddr is a
// loopback or private address. Caddy appends the true TCP peer IP as the last entry in
// X-Forwarded-For, so taking the last entry prevents a client from spoofing earlier entries.
// When RemoteAddr is public or X-Forwarded-For is absent or malformed, RemoteAddr is returned.
func ClientIP(r *http.Request) netip.Addr {
	remote := parseAddr(r.RemoteAddr)
	if !remote.IsValid() {
		return netip.Addr{}
	}
	if !remote.IsLoopback() && !remote.IsPrivate() {
		return remote
	}

	xffValues := r.Header.Values("X-Forwarded-For")
	if len(xffValues) == 0 {
		return remote
	}
	joined := strings.Join(xffValues, ",")
	parts := strings.Split(joined, ",")
	last := strings.TrimSpace(parts[len(parts)-1])
	if last == "" {
		return remote
	}
	forwarded, err := netip.ParseAddr(last)
	if err != nil {
		return remote
	}
	return forwarded.Unmap()
}

func parseAddr(hostPortOrIP string) netip.Addr {
	s := strings.TrimSpace(hostPortOrIP)
	if s == "" {
		return netip.Addr{}
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}
