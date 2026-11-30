package config

import "log/slog"

// Secret holds a sensitive string. Every formatting, logging and JSON path prints "[REDACTED]";
// the only way to the value is the explicit Reveal call.
type Secret string

const redacted = "[REDACTED]"

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return "config.Secret(" + redacted + ")" }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }

// Reveal returns the secret value. Call it only where the value is actually used (for example, to open the
// database connection) and never log the result.
func (s Secret) Reveal() string { return string(s) }
