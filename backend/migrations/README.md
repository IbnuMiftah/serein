# Database migrations (T1.1)

PostgreSQL 18. Files follow the `golang-migrate` naming (`NNNNNN_name.up.sql` / `.down.sql`).
The API never creates or alters tables; it connects as the least-privilege role `serein_app`.

## What the database enforces by itself

| Control | Mechanism | Spec |
|---|---|---|
| Only Argon2id hashes can be stored | `CHECK (password_hash LIKE '$argon2id$%')` | 1.3.2 |
| Audit log is append-only | no UPDATE/DELETE/TRUNCATE privilege for `serein_app`, **plus** triggers that block even the owner | 2.3.2 |
| Audit log is tamper-evident | hash chain computed **inside** the database (the app cannot forge, skip or reorder it); `audit_verify()` walks it; `audit_take_checkpoint()` records the head | 2.3.2 |
| Separation of duties | `CHECK` (decider is neither requester nor target) + triggers (decider must be a `security_officer`, or an `admin` only when a `security_officer` is involved) | 1.1.5 |
| No privilege escalation by the app | `serein_app` cannot insert/revoke a privileged role without a matching **approved** request | 1.1.4 |
| Refresh-token reuse detection | only token hashes stored; one live token per session | 1.4.3 |
| Login throttling without enumeration | keyed by an HMAC of the e-mail, so unknown identifiers behave identically | 1.3.3 |

## Run them

```powershell
# start the stack (T0.2 provides postgres + migrate), then apply:
docker compose -f ops/compose.yml --profile tools run --rm migrate
```

Database tests (strict: fresh DB, up, 68 checks, concurrency, full rollback, up, checks again):

```powershell
docker compose -f ops/compose.yml --profile tools run --rm dbtest     # service added by the wiring brief
```

`tests/t1_1_checks.sql` (schema + security checks), `tests/concurrency.sh` (parallel writers keep the audit chain valid), `tests/run-all.sh` (runs everything).

## First security officer (bootstrap)

The runtime role cannot grant privileged roles. After the first person has registered and verified their e-mail:

```powershell
Get-Content ops\db\bootstrap-first-officer.sql | docker compose -f ops/compose.yml exec -T postgres `
  psql -U serein_owner -d serein -v email=you@example.com
```
It is audited (`role.bootstrap`). It fails with a non-zero exit code if the account is missing or not active.

## Roles

- `serein_owner` (compose `POSTGRES_USER`): owns the schema, runs migrations and bootstrap. **Never used by the API.**
- `serein_app`: created by `ops/db/init/10-roles.sh` on first start (password from `SEREIN_APP_PASSWORD`, at least 24 chars). Timeouts: statement 30 s, lock 5 s, idle-in-transaction 30 s. Run `audit_verify()` in a transaction with `SET LOCAL statement_timeout = '5min'` once the log is large.
- `PUBLIC` has no CONNECT privilege on the database.

## Known limits (documented, tested, and stated in the report)

1. A **superuser** can disable triggers. The hash chain still exposes edits, deletions and truncation.
2. A **full rewrite** of the whole chain by a superuser passes `audit_verify()` unless a checkpoint was exported somewhere the attacker cannot reach. A test demonstrates both cases. Mitigation: export checkpoints off-box (T3 task) and compare.
3. `audit_verify()` is O(n). Fine for this project; at scale you would verify incrementally from the last checkpoint.
4. The `down` migration for `000004_audit` destroys evidence. **Development only.**
