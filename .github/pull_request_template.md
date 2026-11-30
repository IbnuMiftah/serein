## Description
<!-- Briefly describe the change and its goal. -->

## Requirement Traceability
<!-- List all SPEC.md requirement IDs satisfied or touched by this PR (e.g. 1.2.1, 5.1.3). -->
- Reqs: 

## Security Checklist
Please verify each of the following controls before submitting:

- [ ] **Input Validation:** Strict schemas, length limits, types, and server-side validation. Parameterized queries only (`$1`, `$2`), no raw string concatenation.
- [ ] **Authorization Scoping:** Every query and endpoint is scoped to the authenticated owner. Deny by default. RBAC and Separation of Duties enforced where required.
- [ ] **Error Leakage:** Generic errors returned in standard `{code, message, correlation_id}` envelope. No stack traces, DB errors, file paths, or user-enumeration differences leaked.
- [ ] **Secrets & Logging:** No passwords, tokens, TOTP secrets, backup codes, or OTPs logged or committed. Redaction applied to logs.
- [ ] **Cryptographic Hygiene:** No custom cryptography. Project `crypto` package, standard library, `golang.org/x/crypto`, or Android Keystore used. Constant-time comparisons for secrets/tokens.
- [ ] **Security Testing:** Test suite passes. Includes at least one negative test demonstrating that an unauthorized or malicious action fails.

## Verification
<!-- Commands run and results -->
- Backend tests: `go test ./... -count=1`
- Linters / vet: `go vet ./...`
- Android checks: `./gradlew assembleDebug testDebugUnitTest`

