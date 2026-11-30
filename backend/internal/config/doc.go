// Package config loads Serein's settings from environment variables and FAILS CLOSED: if anything required
// is missing, malformed, weak or unsafe, Load returns an error listing every problem (by variable name,
// never by value) and the server must not start.
//
// Secrets (database URL, key-encryption keys, HMAC key) may be given directly (NAME) or as a file path
// (NAME_FILE, for Docker/Kubernetes secrets). They are wrapped so they cannot be printed or logged by accident.
//
// Variables:
//
//	SEREIN_ENV            dev | staging | prod                                  (required)
//	SEREIN_ADDR           listen address, default ":8080"
//	SEREIN_DATABASE_URL   postgres URL; user must be the least-privilege role serein_app (secret)
//	SEREIN_KEK_ACTIVE     id of the key-encryption key used for new data, [a-z0-9]{1,32} (required)
//	SEREIN_KEK_IDS        comma list of every KEK id still in use; defaults to the active id
//	SEREIN_KEK_<ID>       base64, exactly 32 random bytes, one per id (secret)
//	SEREIN_HMAC_KEY       base64, at least 32 random bytes (secret); must differ from every KEK
package config
