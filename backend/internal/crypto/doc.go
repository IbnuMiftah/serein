// Package crypto provides the small set of approved cryptographic operations Serein uses.
// It contains no primitives of its own: everything is built from the Go standard library
// (AES-256-GCM, HMAC-SHA-256, HKDF, crypto/rand).
//
//   - KeyRing: envelope encryption. Every Seal uses a fresh random data key, wrapped by a
//     key-encryption key (KEK) identified in the blob, so KEKs can be rotated and old data stays readable.
//   - Hasher: keyed HMAC-SHA-256 with a separate derived key per purpose (domain separation), used to
//     store refresh tokens, one-time codes and login-throttle identifiers so a database leak alone
//     cannot be used or brute-forced.
//   - RandomToken, NumericCode, BackupCode: unbiased secrets from crypto/rand.
//
// Failure behaviour is deliberately uniform: every decryption failure returns ErrDecrypt.
package crypto
