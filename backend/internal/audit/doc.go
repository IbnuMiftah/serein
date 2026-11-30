// Package audit writes and reads Serein's tamper-evident audit log (spec 2.1, 2.3).
//
// The hash chain is computed INSIDE PostgreSQL (migration 000004), so this package cannot forge, skip or
// reorder entries even if it has a bug. What this package adds:
//
//   - details are sealed with AES-256-GCM (crypto.KeyRing) before they reach the database (2.3.1);
//   - anything that looks like a secret (password, token, key, JWT, bearer header, our 43-character random
//     tokens) is replaced by "[REDACTED]" before sealing, and a warning names the offending key, never the value;
//   - Verify, TakeCheckpoint and List wrap the database functions, decrypting for authorised readers.
//
// Logger accepts a pool or a transaction. Recording inside a business transaction means the audit entry
// commits or rolls back together with the action it describes.
package audit
