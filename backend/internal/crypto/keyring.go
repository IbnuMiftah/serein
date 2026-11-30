package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
)

// KeySize is the size of every AES-256 key in bytes.
const KeySize = 32

// MaxPlaintext bounds a single Seal call (the largest value we expect is an audit-log detail document).
const MaxPlaintext = 16 << 20

const (
	blobVersion = 1
	nonceSize   = 12
	tagSize     = 16
	wrappedSize = KeySize + tagSize
	maxKeyIDLen = 32
	// version(1) + idLen(1) + id(>=1) + wrapNonce + wrapped DEK + dataNonce + tag
	minBlobLen = 2 + 1 + nonceSize + wrappedSize + nonceSize + tagSize
)

// ErrDecrypt is returned for EVERY decryption failure (tampering, wrong key, wrong context, truncation,
// unknown key id, garbage). Callers cannot, and must not, tell the cases apart.
var ErrDecrypt = errors.New("crypto: decryption failed")

var keyIDPattern = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

// KeyRing seals and opens data under envelope encryption.
//
// Blob layout (v1):  version | len(id) | id | wrapNonce(12) | wrappedDEK(48) | dataNonce(12) | ciphertext+tag
//
// Each Seal draws a fresh random 256-bit data key (DEK) and a fresh nonce, so a (key, nonce) pair is never
// reused for data. The DEK is wrapped under the active KEK with a random nonce. NIST SP 800-38D bounds
// random-nonce AES-GCM to 2^32 invocations per key: rotate a KEK long before that (we are many orders of
// magnitude below it). The caller-supplied context (aad) is authenticated, so a blob moved to another
// field or row fails to open.
type KeyRing struct {
	activeID string
	keks     map[string]cipher.AEAD // raw key bytes are not retained
}

// NewKeyRing builds a ring from named KEKs. ids must match [a-z0-9]{1,32}; activeID must be one of them.
func NewKeyRing(activeID string, keys map[string][]byte) (*KeyRing, error) {
	if len(keys) == 0 {
		return nil, errors.New("crypto: no keys supplied")
	}
	ring := &KeyRing{activeID: activeID, keks: make(map[string]cipher.AEAD, len(keys))}
	seen := make(map[string]string, len(keys)) // key bytes -> id, to catch duplicates
	ids := make([]string, 0, len(keys))
	for id := range keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		key := keys[id]
		if !keyIDPattern.MatchString(id) {
			return nil, fmt.Errorf("crypto: key id %q must match [a-z0-9]{1,%d}", id, maxKeyIDLen)
		}
		if len(key) != KeySize {
			return nil, fmt.Errorf("crypto: key %q must be exactly %d bytes", id, KeySize)
		}
		if err := CheckKeyMaterial(key, KeySize); err != nil {
			return nil, fmt.Errorf("crypto: key %q rejected: %w", id, err)
		}
		if other, dup := seen[string(key)]; dup {
			return nil, fmt.Errorf("crypto: keys %q and %q are identical", other, id)
		}
		seen[string(key)] = id
		aead, err := newGCM(key)
		if err != nil {
			return nil, err
		}
		ring.keks[id] = aead
	}
	if _, ok := ring.keks[activeID]; !ok {
		return nil, fmt.Errorf("crypto: active key id %q is not in the ring", activeID)
	}
	return ring, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ActiveID is the id new data is sealed under.
func (r *KeyRing) ActiveID() string { return r.activeID }

// IDs lists the KEK ids in the ring (sorted).
func (r *KeyRing) IDs() []string {
	ids := make([]string, 0, len(r.keks))
	for id := range r.keks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func wrapAAD(header []byte) []byte { return append([]byte("serein/wrap/v1/"), header...) }

func dataAAD(header, aad []byte) []byte {
	out := make([]byte, 0, 16+len(header)+8+len(aad))
	out = append(out, "serein/data/v1/"...)
	out = append(out, header...)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(aad)))
	out = append(out, n[:]...)
	return append(out, aad...)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // since Go 1.24 this never returns an error: it crashes the program if the OS RNG fails
	return b
}

// Seal encrypts plaintext under the active KEK. aad is authenticated context (for example
// "audit.details" or "user:<id>:totp"); the same value must be supplied to Open.
func (r *KeyRing) Seal(plaintext, aad []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, fmt.Errorf("crypto: plaintext too large (%d bytes, limit %d)", len(plaintext), MaxPlaintext)
	}
	kek := r.keks[r.activeID]
	header := append([]byte{blobVersion, byte(len(r.activeID))}, r.activeID...)

	dek := randomBytes(KeySize)
	defer zero(dek)
	dataGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	wrapNonce := randomBytes(nonceSize)
	dataNonce := randomBytes(nonceSize)
	wrapped := kek.Seal(nil, wrapNonce, dek, wrapAAD(header))

	out := make([]byte, 0, len(header)+nonceSize+len(wrapped)+nonceSize+len(plaintext)+tagSize)
	out = append(out, header...)
	out = append(out, wrapNonce...)
	out = append(out, wrapped...)
	out = append(out, dataNonce...)
	out = dataGCM.Seal(out, dataNonce, plaintext, dataAAD(header, aad))
	return out, nil
}

// Open decrypts a blob produced by Seal with the same aad. Every failure is ErrDecrypt.
func (r *KeyRing) Open(blob, aad []byte) ([]byte, error) {
	if len(blob) < minBlobLen || blob[0] != blobVersion {
		return nil, fmt.Errorf("%w: malformed", ErrDecrypt)
	}
	idLen := int(blob[1])
	if idLen < 1 || idLen > maxKeyIDLen || len(blob) < 2+idLen+nonceSize+wrappedSize+nonceSize+tagSize {
		return nil, fmt.Errorf("%w: malformed", ErrDecrypt)
	}
	header := blob[:2+idLen]
	kek, ok := r.keks[string(blob[2:2+idLen])]
	if !ok {
		return nil, fmt.Errorf("%w: unknown key id", ErrDecrypt)
	}
	rest := blob[2+idLen:]
	wrapNonce, rest := rest[:nonceSize], rest[nonceSize:]
	wrapped, rest := rest[:wrappedSize], rest[wrappedSize:]
	dataNonce, ct := rest[:nonceSize], rest[nonceSize:]

	dek, err := kek.Open(nil, wrapNonce, wrapped, wrapAAD(header))
	if err != nil {
		return nil, ErrDecrypt
	}
	defer zero(dek)
	dataGCM, err := newGCM(dek)
	if err != nil {
		return nil, ErrDecrypt
	}
	pt, err := dataGCM.Open(nil, dataNonce, ct, dataAAD(header, aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// String, GoString and LogValue keep key material out of logs and debug output.
func (r *KeyRing) String() string {
	return "KeyRing{active=" + r.activeID + ", ids=[" + strings.Join(r.IDs(), ",") + "]}"
}
func (r *KeyRing) GoString() string     { return r.String() }
func (r *KeyRing) LogValue() slog.Value { return slog.StringValue(r.String()) }

// KeyIDOf returns the id of the KEK a blob was sealed under, without decrypting it. It reads only the
// header, so a forged id proves nothing: Open still authenticates everything.
func KeyIDOf(blob []byte) (string, bool) {
	if len(blob) < minBlobLen || blob[0] != blobVersion {
		return "", false
	}
	n := int(blob[1])
	if n < 1 || n > maxKeyIDLen || len(blob) < 2+n {
		return "", false
	}
	id := string(blob[2 : 2+n])
	if !keyIDPattern.MatchString(id) {
		return "", false
	}
	return id, true
}
