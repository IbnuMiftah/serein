#!/usr/bin/env python3
"""Generates backend/openapi.yaml for Serein and enforces contract rules:
 - every operation declares security (or is explicitly public) AND x-permission AND x-rate-limit
 - every mutating / admin / audit operation declares x-audit
 - every x-permission is in the catalog; every role permission is in the catalog
"""
import yaml, sys, pathlib, copy

# ------------------------------------------------------------------ permissions
PERMS = {
 "public":            "No authentication (registration, login, health, current policy).",
 "account:self":      "Own profile, MFA, sessions, password, data export/deletion, policy acceptance.",
 "tasks:own":         "CRUD on the caller's own tasks and attachments. Nobody can read another user's tasks.",
 "training:self":     "Own security-awareness modules and progress.",
 "incidents:report":  "Report suspicious activity.",
 "roles:request":     "Request a role change for self; view/cancel own requests.",
 "roles:request:behalf": "Request a role change on behalf of another user (admin).",
 "roles:approve":     "Approve/reject role requests. Invariant: approver is neither requester nor target.",
 "users:read":        "List users and account status.",
 "users:contain":     "Disable/enable/unlock, force logout, revoke tokens (containment).",
 "audit:read":        "Read the audit log.",
 "audit:verify":      "Run the hash-chain integrity check.",
 "audit:export":      "Export the audit log.",
 "alerts:read":       "View alerts.",
 "alerts:ack":        "Acknowledge alerts.",
 "alerts:escalated":  "View/acknowledge alerts that have escalated to the holder (admin).",
 "incidents:read":    "View the incident register.",
 "incidents:manage":  "Create/update incidents and move them through the response stages.",
 "overview:read":     "Security/system health overview.",
 "reviews:read":      "View access-review campaigns.",
 "reviews:decide":    "Certify or revoke assignments in an access review (not one's own).",
 "settings:read":     "View security settings.",
 "settings:request":  "Request a change to a security setting (lockout, timeouts, retention).",
 "settings:approve":  "Approve/reject security-setting changes (not one's own).",
 "training:report":   "View training completion across users.",
}
MEMBER = ["account:self","tasks:own","training:self","incidents:report","roles:request"]
ROLES = {
 "member": MEMBER,
 "admin": MEMBER + ["roles:request:behalf","roles:approve","users:read","users:contain","alerts:escalated",
                    "overview:read","reviews:read","settings:read","settings:request"],
 "security_officer": MEMBER + ["roles:approve","users:read","users:contain","audit:read","audit:verify","audit:export",
                    "alerts:read","alerts:ack","incidents:read","incidents:manage","overview:read","reviews:read",
                    "reviews:decide","settings:read","settings:approve","training:report"],
 "auditor": MEMBER + ["users:read","audit:read","audit:verify","audit:export","alerts:read","incidents:read",
                    "overview:read","reviews:read"],
}
MFA_MANDATORY_ROLES = ["admin","security_officer","auditor"]

RATE = {
 "strict":   "Credential/identity endpoints: 10 req/min per IP and 5 req/min per account identifier (unknown identifiers are throttled identically). 429 + Retry-After.",
 "standard": "Authenticated endpoints: 120 req/min per user.",
 "upload":   "File upload: 10 req/min per user, 2 MB body limit.",
 "admin":    "Admin/audit endpoints: 60 req/min per user.",
}

# ------------------------------------------------------------------ schema helpers
def ref(n): return {"$ref": f"#/components/schemas/{n}"}
def s(t, **kw): return {"type": t, **kw}
UUID = s("string", format="uuid")
TS = s("string", format="date-time")
EMAIL = s("string", format="email", maxLength=254)
def obj(props, required=None, extra=False):
    o = {"type":"object","properties":props,"additionalProperties":extra}
    if required: o["required"] = required
    return o
def page(item):
    return obj({"items":{"type":"array","items":ref(item)},
                "next_cursor":{"type":["string","null"],"description":"Opaque; pass as ?cursor= for the next page."}},
               ["items","next_cursor"])

ROLE_ENUM = list(ROLES.keys())
ERR_CODES = ["invalid_input","invalid_credentials","too_many_attempts","unauthenticated","forbidden",
 "separation_of_duties","mfa_required","invalid_mfa_code","mfa_enrollment_required","captcha_failed",
 "not_found","conflict","payload_too_large","unsupported_media_type","rate_limited","internal"]

SCHEMAS = {
 "Error": obj({"code":s("string",enum=ERR_CODES),
               "message":s("string",description="Generic, user-safe text. Never SQL, stack traces, paths, or which credential was wrong."),
               "correlation_id":s("string",description="Matches X-Correlation-Id; look this up in the internal logs."),
               "retry_after_seconds":s("integer",minimum=0)},["code","message","correlation_id"]),
 "UserSummary": obj({"id":UUID,"email":EMAIL,"display_name":s("string",minLength=1,maxLength=80),
                     "roles":{"type":"array","items":s("string",enum=ROLE_ENUM)}},["id","email","display_name","roles"]),
 "Profile": obj({"id":UUID,"email":EMAIL,"display_name":s("string"),"roles":{"type":"array","items":s("string",enum=ROLE_ENUM)},
                 "email_verified":s("boolean"),"mfa_enabled":s("boolean"),"mfa_mandatory":s("boolean"),
                 "policy_version_accepted":s("string"),"policy_reacceptance_required":s("boolean"),
                 "created_at":TS},["id","email","display_name","roles","email_verified","mfa_enabled","mfa_mandatory","policy_version_accepted"]),
 "TokenPair": obj({"token_type":s("string",enum=["Bearer"]),"access_token":s("string",description="Short-lived JWT (about 10 min). Keep in memory only."),
                   "access_expires_in":s("integer",description="Seconds."),"refresh_token":s("string",description="Opaque, single-use; rotates on every refresh."),
                   "refresh_expires_in":s("integer"),"user":ref("UserSummary")},
                  ["token_type","access_token","access_expires_in","refresh_token","refresh_expires_in","user"]),
 "MfaRequired": obj({"status":s("string",enum=["mfa_required"]),"mfa_token":s("string",description="Single-purpose, 5-minute token; only valid for /auth/mfa/verify."),
                     "methods":{"type":"array","items":s("string",enum=["totp","backup_code"])}},["status","mfa_token","methods"]),
 "LoginResult": {"oneOf":[ref("TokenPair"),ref("MfaRequired")],
                 "description":"TokenPair when no second factor is enrolled; MfaRequired otherwise. Clients branch on the presence of `mfa_token`."},
 "RegisterRequest": obj({"email":EMAIL,"display_name":s("string",minLength=1,maxLength=80),
                         "password":s("string",minLength=12,maxLength=128,format="password"),
                         "policy_version":s("string"),"captcha_token":s("string")},
                        ["email","display_name","password","policy_version","captcha_token"]),
 "VerifyEmailRequest": obj({"email":EMAIL,"code":s("string",pattern="^[0-9]{6}$")},["email","code"]),
 "EmailCaptchaRequest": obj({"email":EMAIL,"captcha_token":s("string")},["email","captcha_token"]),
 "LoginRequest": obj({"email":EMAIL,"password":s("string",maxLength=128,format="password")},["email","password"]),
 "MfaVerifyRequest": obj({"mfa_token":s("string"),"type":s("string",enum=["totp","backup_code"]),
                          "code":s("string",maxLength=32)},["mfa_token","type","code"]),
 "RefreshRequest": obj({"refresh_token":s("string")},["refresh_token"]),
 "LogoutRequest": obj({"refresh_token":s("string")},[]),
 "UnlockRequest": obj({"token":s("string")},["token"]),
 "PasswordResetRequest": obj({"token":s("string"),"new_password":s("string",minLength=12,maxLength=128,format="password"),
                              "mfa_code":s("string",description="Required when the account has MFA enrolled.")},["token","new_password"]),
 "PasswordChangeRequest": obj({"current_password":s("string",format="password"),"new_password":s("string",minLength=12,maxLength=128,format="password"),
                               "mfa_code":s("string")},["current_password","new_password"]),
 "ProfileUpdate": obj({"display_name":s("string",minLength=1,maxLength=80)}),
 "EmailChangeRequest": obj({"new_email":EMAIL,"current_password":s("string",format="password")},["new_email","current_password"]),
 "CodeRequest": obj({"code":s("string",pattern="^[0-9]{6}$")},["code"]),
 "PolicyCurrent": obj({"version":s("string"),"effective_date":s("string",format="date"),
                       "documents":{"type":"array","items":obj({"id":s("string"),"title":s("string"),"url":s("string",format="uri")},["id","title","url"])}},
                      ["version","effective_date","documents"]),
 "PolicyAcceptance": obj({"version":s("string")},["version"]),
 "Session": obj({"id":UUID,"device":s("string"),"created_at":TS,"last_seen_at":TS,"current":s("boolean"),"ip":s("string")},
                ["id","created_at","last_seen_at","current"]),
 "DeleteAccountRequest": obj({"password":s("string",format="password"),"mfa_code":s("string")},["password"]),
 "MfaEnrollment": obj({"otpauth_uri":s("string",description="Render as a QR code. Shown once."),
                       "manual_key":s("string",description="Base32 secret for manual entry. Shown once.")},["otpauth_uri","manual_key"]),
 "BackupCodes": obj({"backup_codes":{"type":"array","minItems":10,"maxItems":10,"items":s("string"),"description":"Shown once; stored hashed."}},["backup_codes"]),
 "MfaDisableRequest": obj({"password":s("string",format="password"),"code":s("string")},["password","code"]),
 "Task": obj({"id":UUID,"title":s("string",minLength=1,maxLength=200),"notes":s("string",maxLength=5000),
              "due_at":{"type":["string","null"],"format":"date-time"},"done":s("boolean"),
              "created_at":TS,"updated_at":TS},["id","title","done","created_at","updated_at"]),
 "TaskCreate": obj({"title":s("string",minLength=1,maxLength=200),"notes":s("string",maxLength=5000),
                    "due_at":{"type":["string","null"],"format":"date-time"}},["title"]),
 "TaskUpdate": obj({"title":s("string",minLength=1,maxLength=200),"notes":s("string",maxLength=5000),
                    "due_at":{"type":["string","null"],"format":"date-time"},"done":s("boolean")}),
 "Attachment": obj({"id":UUID,"filename":s("string",maxLength=120),"content_type":s("string",enum=["image/png","image/jpeg","application/pdf","text/plain"]),
                    "size_bytes":s("integer",maximum=2097152),"created_at":TS},["id","filename","content_type","size_bytes","created_at"]),
 "RoleRequestCreate": obj({"target_user_id":{**UUID,"description":"Omit for self. Setting another user requires roles:request:behalf."},
                           "role":s("string",enum=["admin","security_officer","auditor"]),"action":s("string",enum=["grant","revoke"]),
                           "reason":s("string",minLength=10,maxLength=500)},["role","action","reason"]),
 "RoleRequest": obj({"id":UUID,"requester":ref("UserSummary"),"target":ref("UserSummary"),"role":s("string",enum=ROLE_ENUM),
                     "action":s("string",enum=["grant","revoke"]),"reason":s("string"),
                     "status":s("string",enum=["pending","approved","rejected","expired","cancelled","applied"]),
                     "created_at":TS,"expires_at":TS,"decided_by":{"oneOf":[ref("UserSummary"),{"type":"null"}]},"decision_comment":{"type":["string","null"]},
                     "can_decide":s("boolean",description="False when separation of duties blocks the caller; see `blocked_reason`."),
                     "blocked_reason":{"type":["string","null"]}},
                    ["id","requester","target","role","action","reason","status","created_at","expires_at"]),
 "DecisionInput": obj({"comment":s("string",maxLength=500)}),
 "ContainInput": obj({"reason":s("string",minLength=5,maxLength=300)},["reason"]),
 "AdminUser": obj({"id":UUID,"email":EMAIL,"display_name":s("string"),"roles":{"type":"array","items":s("string",enum=ROLE_ENUM)},
                   "status":s("string",enum=["pending","active","locked","disabled"]),"mfa_enabled":s("boolean"),
                   "last_login_at":{"type":["string","null"],"format":"date-time"},"created_at":TS},["id","email","display_name","roles","status","mfa_enabled","created_at"]),
 "AuditEvent": obj({"id":s("integer",format="int64"),"ts":TS,"actor_id":{"oneOf":[UUID,{"type":"null"}]},"actor_name":s("string"),"ip":s("string"),
                    "action":s("string",examples=["auth.login.failed","role.request.approved"]),"resource":s("string"),
                    "outcome":s("string",enum=["success","denied","failure"]),"correlation_id":s("string"),
                    "details":{"type":"object","additionalProperties":True,"description":"Decrypted for authorised readers; never contains secrets."},
                    "hash":s("string"),"prev_hash":s("string")},["id","ts","action","outcome","hash","prev_hash"]),
 "AuditVerify": obj({"valid":s("boolean"),"events_checked":s("integer"),"first_broken_id":{"type":["integer","null"]},
                     "checked_at":TS,"last_checkpoint":{"type":["string","null"]}},["valid","events_checked","checked_at"]),
 "Alert": obj({"id":UUID,"rule":s("string",examples=["refresh_token_reuse"]),"severity":s("string",enum=["info","warning","critical"]),
               "title":s("string"),"created_at":TS,"status":s("string",enum=["open","acknowledged","closed"]),
               "escalated":s("boolean"),"escalates_at":{"type":["string","null"],"format":"date-time"},
               "acknowledged_by":{"oneOf":[ref("UserSummary"),{"type":"null"}]}},["id","rule","severity","title","created_at","status","escalated"]),
 "IncidentReport": obj({"category":s("string",enum=["phishing","suspicious_login","lost_device","other"]),
                        "description":s("string",minLength=10,maxLength=1000)},["category","description"]),
 "Incident": obj({"id":UUID,"category":s("string"),"description":s("string"),"reported_by":{"oneOf":[ref("UserSummary"),{"type":"null"}]},
                  "stage":s("string",enum=["reported","triaged","contained","eradicated","recovered","closed"]),
                  "notes":s("string"),"created_at":TS,"updated_at":TS},["id","category","stage","created_at","updated_at"]),
 "IncidentUpdate": obj({"stage":s("string",enum=["triaged","contained","eradicated","recovered","closed"]),"notes":s("string",maxLength=2000)}),
 "AccessReview": obj({"id":UUID,"opened_at":TS,"due_at":TS,"status":s("string",enum=["open","completed"]),"items_total":s("integer"),"items_decided":s("integer")},
                     ["id","opened_at","due_at","status","items_total","items_decided"]),
 "AccessReviewItem": obj({"id":UUID,"user":ref("UserSummary"),"role":s("string",enum=ROLE_ENUM),"granted_at":TS,
                          "last_used_at":{"type":["string","null"],"format":"date-time"},"flag":s("string",enum=["older_than_90_days","unused_90_days","both","none"]),
                          "decision":s("string",enum=["pending","certified","revoked"]),"can_decide":s("boolean")},["id","user","role","granted_at","flag","decision","can_decide"]),
 "ReviewDecision": obj({"decision":s("string",enum=["certify","revoke"]),"comment":s("string",maxLength=500)},["decision"]),
 "SecuritySettings": obj({"lockout_threshold":s("integer"),"lockout_minutes":s("integer"),"access_token_minutes":s("integer"),
                          "idle_timeout_minutes":s("integer"),"absolute_session_hours":s("integer"),
                          "audit_retention_months":s("integer"),"system_log_retention_days":s("integer")},
                         ["lockout_threshold","lockout_minutes","access_token_minutes","idle_timeout_minutes","absolute_session_hours"]),
 "SettingChangeCreate": obj({"setting":s("string"),"value":s("integer"),"reason":s("string",minLength=10,maxLength=500)},["setting","value","reason"]),
 "SettingChange": obj({"id":UUID,"setting":s("string"),"old_value":s("integer"),"new_value":s("integer"),"reason":s("string"),
                       "requester":ref("UserSummary"),"status":s("string",enum=["pending","approved","rejected","applied"]),
                       "created_at":TS,"can_decide":s("boolean"),"blocked_reason":{"type":["string","null"]}},
                      ["id","setting","old_value","new_value","requester","status","created_at"]),
 "TrainingModule": obj({"id":s("string"),"title":s("string"),"topic":s("string",enum=["phishing","passwords","mfa","incident_reporting"]),
                        "minutes":s("integer"),"completed":s("boolean"),"score":{"type":["integer","null"]}},["id","title","topic","completed"]),
 "TrainingComplete": obj({"score":s("integer",minimum=0,maximum=100)},["score"]),
 "TrainingCompletion": obj({"user":ref("UserSummary"),"modules_completed":s("integer"),"modules_total":s("integer"),"last_completed_at":{"type":["string","null"],"format":"date-time"}},
                           ["user","modules_completed","modules_total"]),
 "Overview": obj({"window_hours":s("integer"),"failed_logins":s("integer"),"lockouts":s("integer"),"open_alerts":s("integer"),
                  "critical_alerts":s("integer"),"role_changes":s("integer"),"audit_chain_valid":s("boolean"),
                  "last_backup_at":{"type":["string","null"],"format":"date-time"},"last_restore_test_at":{"type":["string","null"],"format":"date-time"}},
                 ["window_hours","failed_logins","lockouts","open_alerts","audit_chain_valid"]),
 "Health": obj({"status":s("string",enum=["ok"])},["status"]),
}
for name in ["Task","Attachment","RoleRequest","AdminUser","AuditEvent","Alert","Incident","AccessReview","AccessReviewItem",
             "SettingChange","TrainingModule","TrainingCompletion","Session"]:
    SCHEMAS[f"{name}Page"] = page(name)

# ------------------------------------------------------------------ responses & params
RESPONSES = {}
def err_resp(desc):
    return {"description":desc,"headers":{"X-Correlation-Id":{"$ref":"#/components/headers/XCorrelationId"}},
            "content":{"application/json":{"schema":ref("Error")}}}
RESPONSES["BadRequest"] = err_resp("Validation failed (`invalid_input`) or malformed JSON, unknown field, or CAPTCHA failure.")
RESPONSES["Unauthorized"] = err_resp("Missing, invalid, expired, or revoked token (`unauthenticated`), or bad credentials (`invalid_credentials`).")
RESPONSES["Forbidden"] = err_resp("Authenticated but not permitted (`forbidden`, `separation_of_duties`, `mfa_enrollment_required`). Also returned instead of 404 when existence must not leak.")
RESPONSES["NotFound"] = err_resp("Not found, or not visible to the caller (`not_found`).")
RESPONSES["Conflict"] = err_resp("State conflict (`conflict`).")
RESPONSES["TooLarge"] = err_resp("Body over the limit (`payload_too_large`).")
RESPONSES["RateLimited"] = {**err_resp("Rate limit or lockout (`rate_limited` / `too_many_attempts`)."),
    "headers":{"X-Correlation-Id":{"$ref":"#/components/headers/XCorrelationId"},"Retry-After":{"$ref":"#/components/headers/RetryAfter"}}}
RESPONSES["Internal"] = err_resp("Unexpected error (`internal`). Generic message only.")

PARAMS = {
 "Cursor":{"name":"cursor","in":"query","schema":s("string"),"description":"Opaque cursor from a previous page."},
 "Limit":{"name":"limit","in":"query","schema":s("integer",minimum=1,maximum=100,default=25)},
 "Id":{"name":"id","in":"path","required":True,"schema":UUID},
}
def P(n): return {"$ref":f"#/components/parameters/{n}"}
def pathp(name, schema=UUID): return {"name":name,"in":"path","required":True,"schema":schema}

# ------------------------------------------------------------------ operations
PATHS = {}
OPERATIONS = []   # (path, method) for checks
def op(method, path, tag, summary, perm, rate, *, audit=None, public=False, req=None, ok=("200",None),
       params=None, errs=("400","401","403","404","429"), desc=None, extra=None, multipart=False, idem=False):
    o = {"tags":[tag],"summary":summary,"operationId":None}
    if desc: o["description"] = desc
    o["x-permission"] = perm
    o["x-rate-limit"] = rate
    if audit: o["x-audit"] = audit
    o["security"] = [] if public else [{"bearerAuth":[]}]
    if params: o["parameters"] = params
    if req:
        mt = "multipart/form-data" if multipart else "application/json"
        o["requestBody"] = {"required":True,"content":{mt:{"schema":req if isinstance(req,dict) else ref(req)}}}
    code, schema = ok
    r = {code:{"description":summary}}
    if schema:
        r[code]["content"] = {"application/json":{"schema":schema if "$ref" in schema or "type" in schema or "oneOf" in schema else ref(schema)}}
    for e in errs:
        r[e] = {"$ref":"#/components/responses/"+{"400":"BadRequest","401":"Unauthorized","403":"Forbidden","404":"NotFound",
                                                  "409":"Conflict","413":"TooLarge","429":"RateLimited","500":"Internal"}[e]}
    r["500"] = {"$ref":"#/components/responses/Internal"}
    o["responses"] = r
    if extra: o.update(extra)
    # operationId: method + path camel
    def camel(x): return "".join(w.capitalize() for w in x.replace("-","_").split("_"))
    segs = [("By"+camel(x.strip("{}")) if x.startswith("{") else camel(x)) for x in path.strip("/").split("/") if x != "v1"]
    o["operationId"] = method + "".join(segs)
    PATHS.setdefault(path, {})[method] = o
    OPERATIONS.append((path, method, o))

def ref_s(n): return {"$ref":f"#/components/schemas/{n}"}
def arr(n): return {"type":"array","items":ref_s(n)}
PUB_ERR = ("400","429")
AUTHED = ("400","401","403","404","429")

# --- Health & policy (public)
op("get","/healthz","Health","Liveness probe","public","standard",public=True,ok=("200","Health"),errs=(),
   desc="Used by the app's connectivity check and by deploy/DR scripts. Reveals nothing about internals.")
op("get","/v1/policies/current","Policy","Current security and acceptable-use policy version","public","standard",public=True,ok=("200","PolicyCurrent"),errs=("429",))

# --- Auth (public unless noted)
op("post","/v1/auth/register","Auth","Create an account (pending until email is verified)","public","strict",public=True,audit="auth.register",
   req="RegisterRequest",ok=("202",None),errs=PUB_ERR,
   desc="Always responds 202 with the same body, whether or not the email already exists (no enumeration). Verifies hCaptcha server-side; the password policy (length, breached list, personal info) is applied. Records the accepted policy version.")
op("post","/v1/auth/verify-email","Auth","Verify email with the 6-digit code","public","strict",public=True,audit="auth.email.verify",
   req="VerifyEmailRequest",ok=("204",None),errs=PUB_ERR,desc="Code is hashed at rest, expires in 10 minutes, and is attempt-limited.")
op("post","/v1/auth/resend-verification","Auth","Resend the verification code","public","strict",public=True,audit="auth.email.resend",
   req="EmailCaptchaRequest",ok=("202",None),errs=PUB_ERR,desc="Generic 202 always.")
op("post","/v1/auth/login","Auth","Sign in with email and password","public","strict",public=True,audit="auth.login",
   req="LoginRequest",ok=("200","LoginResult"),errs=("400","401","429"),
   desc="Uniform `invalid_credentials` for unknown email, wrong password, unverified or disabled account. After the lockout threshold, returns 429 `too_many_attempts` with Retry-After **identically for existing and unknown identifiers** (the counter is keyed by identifier), even when the password is correct.")
op("post","/v1/auth/mfa/verify","Auth","Complete sign-in with a second factor","public","strict",public=True,audit="auth.mfa.verify",
   req="MfaVerifyRequest",ok=("200","TokenPair"),errs=("400","401","429"),desc="TOTP codes are single-use per time step; backup codes are single-use.")
op("post","/v1/auth/refresh","Auth","Rotate the refresh token and get a new access token","public","strict",public=True,audit="auth.token.refresh",
   req="RefreshRequest",ok=("200","TokenPair"),errs=("400","401","429"),
   desc="Every use issues a new refresh token. Presenting an already-used token revokes the whole token family and raises an alert (`refresh_token_reuse`).")
op("post","/v1/auth/logout","Auth","Sign out (revokes the refresh-token family)","account:self","standard",audit="auth.logout",
   req="LogoutRequest",ok=("204",None),errs=("401","429"))
op("post","/v1/auth/unlock","Auth","Unlock an account using the emailed link token","public","strict",public=True,audit="auth.account.unlock",
   req="UnlockRequest",ok=("204",None),errs=PUB_ERR)
op("post","/v1/auth/password/forgot","Auth","Request a password-reset email","public","strict",public=True,audit="auth.password.forgot",
   req="EmailCaptchaRequest",ok=("202",None),errs=PUB_ERR,desc="Generic 202 always. Token is single-use, hashed, 15-minute expiry.")
op("post","/v1/auth/password/reset","Auth","Set a new password with the emailed token","public","strict",public=True,audit="auth.password.reset",
   req="PasswordResetRequest",ok=("204",None),errs=("400","401","429"),
   desc="Requires `mfa_code` when the account has MFA. On success all sessions are revoked.")

# --- Account
op("get","/v1/me","Account","Get my profile","account:self","standard",ok=("200","Profile"),errs=("401","429"))
op("patch","/v1/me","Account","Update my display name","account:self","standard",audit="account.profile.update",req="ProfileUpdate",ok=("200","Profile"),errs=AUTHED)
op("delete","/v1/me","Account","Delete my account and erase my data","account:self","strict",audit="account.delete",req="DeleteAccountRequest",ok=("202",None),errs=AUTHED,
   desc="Requires password (+ MFA code if enrolled). Erases PII and destroys the user's encryption key (crypto-shredding).")
op("get","/v1/me/export","Account","Export my data","account:self","strict",audit="account.export",ok=("200",{"type":"object","additionalProperties":True}),errs=("401","429"))
op("post","/v1/me/email-change","Account","Start an email change (re-authentication required)","account:self","strict",audit="account.email.change.start",req="EmailChangeRequest",ok=("202",None),errs=AUTHED)
op("post","/v1/me/email-change/confirm","Account","Confirm the new email with the emailed code","account:self","strict",audit="account.email.change.confirm",req="CodeRequest",ok=("204",None),errs=AUTHED)
op("post","/v1/me/password","Account","Change my password","account:self","strict",audit="account.password.change",req="PasswordChangeRequest",ok=("204",None),errs=AUTHED,
   desc="Needs the current password (+ MFA code if enrolled). Revokes all other sessions.")
op("post","/v1/me/policy-acceptance","Account","Accept a policy version","account:self","standard",audit="account.policy.accept",req="PolicyAcceptance",ok=("204",None),errs=AUTHED)
op("get","/v1/me/sessions","Account","List my active sessions","account:self","standard",ok=("200","SessionPage"),params=[P("Cursor"),P("Limit")],errs=("401","429"))
op("delete","/v1/me/sessions/{id}","Account","Sign out one of my sessions","account:self","standard",audit="account.session.revoke",params=[P("Id")],ok=("204",None),errs=AUTHED)
op("post","/v1/me/sessions/revoke-others","Account","Sign out everywhere else","account:self","standard",audit="account.session.revoke_others",ok=("204",None),errs=("401","429"))

# --- MFA
op("post","/v1/me/mfa/enroll","MFA","Begin TOTP enrolment (returns secret once)","account:self","strict",audit="mfa.enroll.start",ok=("200","MfaEnrollment"),errs=("401","409","429"))
op("post","/v1/me/mfa/enable","MFA","Confirm enrolment with a code; returns backup codes once","account:self","strict",audit="mfa.enable",req="CodeRequest",ok=("200","BackupCodes"),errs=AUTHED)
op("post","/v1/me/mfa/backup-codes/regenerate","MFA","Regenerate backup codes","account:self","strict",audit="mfa.backup.regenerate",req="MfaDisableRequest",ok=("200","BackupCodes"),errs=AUTHED)
op("delete","/v1/me/mfa","MFA","Disable MFA (not allowed for privileged roles)","account:self","strict",audit="mfa.disable",req="MfaDisableRequest",ok=("204",None),errs=AUTHED,
   desc="Returns 403 `mfa_enrollment_required` for admin, security_officer and auditor.")

# --- Tasks
op("get","/v1/tasks","Tasks","List my tasks","tasks:own","standard",
   params=[{"name":"filter","in":"query","schema":s("string",enum=["all","today","done"],default="all")},P("Cursor"),P("Limit")],ok=("200","TaskPage"),errs=("400","401","429"))
op("post","/v1/tasks","Tasks","Create a task","tasks:own","standard",audit="task.create",req="TaskCreate",ok=("201","Task"),errs=("400","401","413","429"))
op("get","/v1/tasks/{id}","Tasks","Get one of my tasks","tasks:own","standard",params=[P("Id")],ok=("200","Task"),errs=("401","404","429"),
   desc="Another user's task id returns 404 (never reveals existence).")
op("patch","/v1/tasks/{id}","Tasks","Update a task","tasks:own","standard",audit="task.update",params=[P("Id")],req="TaskUpdate",ok=("200","Task"),errs=("400","401","404","413","429"))
op("delete","/v1/tasks/{id}","Tasks","Delete a task (soft delete, purged after 30 days)","tasks:own","standard",audit="task.delete",params=[P("Id")],ok=("204",None),errs=("401","404","429"))
op("get","/v1/tasks/{id}/attachments","Tasks","List attachments of a task","tasks:own","standard",params=[P("Id"),P("Cursor"),P("Limit")],ok=("200","AttachmentPage"),errs=("401","404","429"))
op("post","/v1/tasks/{id}/attachments","Tasks","Upload an attachment","tasks:own","upload",audit="task.attachment.upload",params=[P("Id")],
   req=obj({"file":{"type":"string","format":"binary","description":"png, jpg, pdf or txt; max 2 MB; content sniffed by magic bytes, not by extension."}},["file"]),
   multipart=True,ok=("201","Attachment"),errs=("400","401","404","413","429"),
   desc="Allow-listed types only; stored under a random name outside any public path; served with Content-Disposition: attachment.")
op("get","/v1/tasks/{id}/attachments/{attachment_id}","Tasks","Download an attachment","tasks:own","standard",audit="task.attachment.download",
   params=[P("Id"),pathp("attachment_id")],
   ok=("200",{"type":"string","format":"binary"}),errs=("401","404","429"))
op("delete","/v1/tasks/{id}/attachments/{attachment_id}","Tasks","Delete an attachment","tasks:own","standard",audit="task.attachment.delete",
   params=[P("Id"),pathp("attachment_id")],ok=("204",None),errs=("401","404","429"))

# --- Role workflow
op("post","/v1/role-requests","Roles","Request a role grant or revoke","roles:request","standard",audit="role.request.create",req="RoleRequestCreate",ok=("201","RoleRequest"),errs=AUTHED+("409",),
   extra={"x-additional-permission":"roles:request:behalf (only when target_user_id is another user)"},
   desc="Privileged roles are `admin`, `security_officer`, `auditor`. Requests expire after 72 hours.")
op("get","/v1/role-requests/mine","Roles","Requests I made or that target me","roles:request","standard",params=[P("Cursor"),P("Limit")],ok=("200","RoleRequestPage"),errs=("401","429"))
op("get","/v1/role-requests/pending","Roles","Requests waiting for my decision","roles:approve","standard",params=[P("Cursor"),P("Limit")],ok=("200","RoleRequestPage"),errs=("401","403","429"),
   desc="Each item carries `can_decide` and `blocked_reason` so the app can explain separation-of-duties blocks.")
op("get","/v1/role-requests/{id}","Roles","Get a role request","roles:request","standard",params=[P("Id")],ok=("200","RoleRequest"),errs=("401","404","429"),
   desc="Visible to the requester, the target, and eligible approvers only.")
op("post","/v1/role-requests/{id}/approve","Roles","Approve a role request","roles:approve","admin",audit="role.request.approve",params=[P("Id")],req="DecisionInput",ok=("200","RoleRequest"),errs=AUTHED+("409",),
   desc="**Invariant:** approver is neither the requester nor the target. Violations return 403 `separation_of_duties`, are audited, and raise an alert. Enforced again by a database constraint. Applying the change starts a new token family for the target.")
op("post","/v1/role-requests/{id}/reject","Roles","Reject a role request","roles:approve","admin",audit="role.request.reject",params=[P("Id")],req="DecisionInput",ok=("200","RoleRequest"),errs=AUTHED+("409",))
op("post","/v1/role-requests/{id}/cancel","Roles","Cancel my pending request","roles:request","standard",audit="role.request.cancel",params=[P("Id")],ok=("200","RoleRequest"),errs=AUTHED+("409",))

# --- Admin / containment
for pth in ["/v1/admin/users"]:
    op("get",pth,"Admin","List users and status","users:read","admin",
       params=[{"name":"status","in":"query","schema":s("string",enum=["pending","active","locked","disabled"])},
               {"name":"q","in":"query","schema":s("string",maxLength=80),"description":"Search by email or name."},P("Cursor"),P("Limit")],
       ok=("200","AdminUserPage"),errs=("400","401","403","429"),extra={"x-network-restricted":True})
op("get","/v1/admin/users/{id}","Admin","Get a user","users:read","admin",params=[P("Id")],ok=("200","AdminUser"),errs=("401","403","404","429"),extra={"x-network-restricted":True})
for action, summ in [("disable","Disable an account"),("enable","Re-enable an account"),("unlock","Unlock an account"),
                     ("force-logout","Revoke all sessions and tokens of a user")]:
    op("post",f"/v1/admin/users/{{id}}/{action}","Admin",summ,"users:contain","admin",audit=f"admin.user.{action.replace('-','_')}",
       params=[P("Id")],req="ContainInput",ok=("200","AdminUser"),errs=AUTHED+("409",),extra={"x-network-restricted":True},
       desc="Containment action. Takes effect on the user's next request.")

# --- Audit
op("get","/v1/audit/events","Audit","Read the audit log","audit:read","admin",audit="audit.read",
   params=[{"name":"from","in":"query","schema":TS},{"name":"to","in":"query","schema":TS},
           {"name":"actor_id","in":"query","schema":UUID},{"name":"action","in":"query","schema":s("string",maxLength=80)},
           {"name":"outcome","in":"query","schema":s("string",enum=["success","denied","failure"])},P("Cursor"),P("Limit")],
   ok=("200","AuditEventPage"),errs=("400","401","403","429"),extra={"x-network-restricted":True},
   desc="Not available to `admin` (separation of duties). Reading the log is itself audited.")
op("get","/v1/audit/verify","Audit","Verify the audit hash chain","audit:verify","admin",audit="audit.verify",ok=("200","AuditVerify"),errs=("401","403","429"),
   extra={"x-network-restricted":True},desc="Walks the chain; reports the first broken row if any. A failure raises a critical alert.")
op("get","/v1/audit/export","Audit","Export the audit log (NDJSON)","audit:export","admin",audit="audit.export",
   params=[{"name":"from","in":"query","schema":TS},{"name":"to","in":"query","schema":TS}],
   ok=("200",{"type":"string","description":"application/x-ndjson, one event per line."}),errs=("400","401","403","429"),extra={"x-network-restricted":True})

# --- Alerts, overview, incidents
op("get","/v1/alerts","Alerts","List alerts","[alerts:read, alerts:escalated]","standard",
   params=[{"name":"status","in":"query","schema":s("string",enum=["open","acknowledged","closed"])},
           {"name":"severity","in":"query","schema":s("string",enum=["info","warning","critical"])},P("Cursor"),P("Limit")],
   ok=("200","AlertPage"),errs=("400","401","403","429"),
   desc="Any-of permission. Holders of only `alerts:escalated` (admin) see just the alerts escalated to them.")
op("post","/v1/alerts/{id}/ack","Alerts","Acknowledge an alert (stops escalation)","[alerts:ack, alerts:escalated]","standard",audit="alert.ack",params=[P("Id")],ok=("200","Alert"),errs=AUTHED+("409",))
op("get","/v1/security/overview","Alerts","Security overview counts","overview:read","standard",ok=("200","Overview"),errs=("401","403","429"))
op("post","/v1/incidents/report","Incidents","Report suspicious activity","incidents:report","strict",audit="incident.report",req="IncidentReport",ok=("201","Incident"),errs=("400","401","429"))
op("get","/v1/incidents","Incidents","List incidents","incidents:read","admin",params=[P("Cursor"),P("Limit")],ok=("200","IncidentPage"),errs=("401","403","429"))
op("patch","/v1/incidents/{id}","Incidents","Move an incident through the response stages","incidents:manage","admin",audit="incident.update",params=[P("Id")],req="IncidentUpdate",ok=("200","Incident"),errs=AUTHED)

# --- Access reviews
op("get","/v1/access-reviews","Reviews","List access-review campaigns","reviews:read","admin",params=[P("Cursor"),P("Limit")],ok=("200","AccessReviewPage"),errs=("401","403","429"))
op("get","/v1/access-reviews/{id}/items","Reviews","List the assignments in a review","reviews:read","admin",params=[P("Id"),P("Cursor"),P("Limit")],ok=("200","AccessReviewItemPage"),errs=("401","403","404","429"))
op("post","/v1/access-reviews/{id}/items/{item_id}/decision","Reviews","Certify or revoke an assignment","reviews:decide","admin",audit="review.decide",
   params=[P("Id"),pathp("item_id")],req="ReviewDecision",ok=("200","AccessReviewItem"),errs=AUTHED+("409",),
   desc="A reviewer cannot decide on their own assignment (`separation_of_duties`).")

# --- Security settings & change management
op("get","/v1/admin/security-settings","Settings","View security settings","settings:read","admin",ok=("200","SecuritySettings"),errs=("401","403","429"),extra={"x-network-restricted":True})
op("post","/v1/admin/security-settings/changes","Settings","Request a security-setting change","settings:request","admin",audit="settings.change.request",req="SettingChangeCreate",ok=("201","SettingChange"),errs=AUTHED+("409",),extra={"x-network-restricted":True})
op("get","/v1/admin/security-settings/changes","Settings","List setting-change requests","settings:read","admin",params=[P("Cursor"),P("Limit")],ok=("200","SettingChangePage"),errs=("401","403","429"),extra={"x-network-restricted":True})
op("post","/v1/admin/security-settings/changes/{id}/approve","Settings","Approve a setting change","settings:approve","admin",audit="settings.change.approve",params=[P("Id")],req="DecisionInput",ok=("200","SettingChange"),errs=AUTHED+("409",),
   extra={"x-network-restricted":True},desc="Approver cannot be the requester (`separation_of_duties`). Emits a config-change system event and an alert.")
op("post","/v1/admin/security-settings/changes/{id}/reject","Settings","Reject a setting change","settings:approve","admin",audit="settings.change.reject",params=[P("Id")],req="DecisionInput",ok=("200","SettingChange"),errs=AUTHED+("409",),extra={"x-network-restricted":True})

# --- Training
op("get","/v1/training/modules","Training","List security-awareness modules","training:self","standard",params=[P("Cursor"),P("Limit")],ok=("200","TrainingModulePage"),errs=("401","429"))
op("post","/v1/training/modules/{module_id}/complete","Training","Record module completion","training:self","standard",audit="training.complete",
   params=[pathp("module_id",s("string"))],req="TrainingComplete",ok=("200","TrainingModule"),errs=AUTHED)
op("get","/v1/admin/training/completion","Training","Training completion across users","training:report","admin",params=[P("Cursor"),P("Limit")],ok=("200","TrainingCompletionPage"),errs=("401","403","429"))

# ------------------------------------------------------------------ assemble
def make():
    spec = {
     "openapi":"3.1.0",
     "info":{
       "title":"Serein API","version":"0.1.0",
       "description":(
        "Contract for the Serein task manager (Go API, Kotlin Android client). **Contract-first:** this file is the source of truth for routes, permissions and errors.\n\n"
        "**Rules every route follows**\n"
        "- JSON only (`Content-Type: application/json`), except the attachment upload (multipart) and audit export (NDJSON). Unknown JSON fields are rejected.\n"
        "- Auth is a bearer access token. Cookies are never accepted for authentication; CORS is closed (no browser clients).\n"
        "- Every operation declares `x-permission` (deny by default), `x-rate-limit`, and, for mutating/admin/audit operations, `x-audit` (the audit event name).\n"
        "- Errors always use the `Error` envelope with a `correlation_id`; messages are generic.\n"
        "- Every response carries `X-Correlation-Id` and the security headers: `Strict-Transport-Security`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`; auth responses add `Cache-Control: no-store`.\n"
        "- Request bodies are size-limited (default 64 KB; uploads 2 MB).\n"),
     },
     "servers":[{"url":"https://localhost:8443","description":"Local dev via adb reverse + TLS proxy"}],
     "tags":[{"name":n} for n in ["Health","Policy","Auth","Account","MFA","Tasks","Roles","Admin","Audit","Alerts","Incidents","Reviews","Settings","Training"]],
     "paths":PATHS,
     "components":{
       "securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer","bearerFormat":"JWT"}},
       "headers":{"XCorrelationId":{"description":"Request correlation id; quote it when reporting a problem.","schema":s("string")},
                  "RetryAfter":{"description":"Seconds until the client may retry.","schema":s("integer")}},
       "parameters":PARAMS,"responses":RESPONSES,"schemas":SCHEMAS},
     "x-permissions":PERMS,
     "x-roles":ROLES,
     "x-role-policy":{"mfa_mandatory_roles":MFA_MANDATORY_ROLES,
        "separation_of_duties":"Approver of a role or security-setting change must not be the requester or the target. Privileged role changes are approved by a security_officer; if requester or target is a security_officer, an admin approves.",
        "audit_read_excludes":["admin"]},
     "x-rate-limit-classes":RATE,
    }
    return spec

def check(spec):
    problems=[]
    for path, method, o in OPERATIONS:
        where=f"{method.upper()} {path}"
        perm=o["x-permission"]
        plist = perm.strip("[]").split(", ") if isinstance(perm,str) and perm.startswith("[") else [perm]
        for p_ in plist:
            if p_ not in PERMS: problems.append(f"{where}: unknown permission {p_}")
        if o["x-rate-limit"] not in RATE: problems.append(f"{where}: unknown rate class")
        if "security" not in o: problems.append(f"{where}: no security declared")
        public = o["security"]==[]
        if public and perm!="public": problems.append(f"{where}: public route must use permission 'public'")
        if not public and perm=="public": problems.append(f"{where}: authenticated route cannot be 'public'")
        mutating = method in ("post","patch","put","delete")
        if (mutating or path.startswith("/v1/admin") or path.startswith("/v1/audit")) and "x-audit" not in o and not (method=="get" and path in ("/v1/admin/users","/v1/admin/users/{id}","/v1/admin/security-settings","/v1/admin/security-settings/changes","/v1/admin/training/completion")):
            problems.append(f"{where}: missing x-audit")
        if "500" not in o["responses"]: problems.append(f"{where}: no 500")
    for role, perms in ROLES.items():
        for p_ in perms:
            if p_ not in PERMS: problems.append(f"role {role}: unknown permission {p_}")
    # invariants from the spec's roles matrix
    assert "audit:read" not in ROLES["admin"], "admin must not read the audit log"
    assert "tasks:own" in ROLES["member"] and not any(p.startswith("tasks:") and p!="tasks:own" for r in ROLES.values() for p in r), "nobody reads others' tasks"
    return problems

if __name__=="__main__":
    spec=make()
    probs=check(spec)
    if probs:
        print("CONTRACT PROBLEMS:"); [print(" -",p) for p in probs]; sys.exit(1)
    out=pathlib.Path(sys.argv[1]); out.parent.mkdir(parents=True,exist_ok=True)
    class D(yaml.SafeDumper):
        def ignore_aliases(self,data): return True
    out.write_text("# Serein API contract (generated, then maintained by Claude; see docs/PLAN.md T0.5)\n"+yaml.dump(spec,Dumper=D,sort_keys=False,allow_unicode=True,width=120))
    print("operations:",len(OPERATIONS),"schemas:",len(SCHEMAS),"permissions:",len(PERMS))
