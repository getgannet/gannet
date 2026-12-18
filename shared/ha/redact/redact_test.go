package redact

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestURL(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		want      string
		forbidden []string
	}{
		{
			name:  "empty",
			input: "",
			want:  "",
		},
		{
			name:  "nats without credentials",
			input: "nats://nats-1.internal:4222",
			want:  "nats://nats-1.internal:4222",
		},
		{
			name:      "nats with user and password",
			input:     "nats://mgmt:supersecret@nats-1.internal:4222",
			want:      "nats://nats-1.internal:4222",
			forbidden: []string{"mgmt", "supersecret"},
		},
		{
			name:      "nats with token only",
			input:     "nats://tok_secret_value@nats-1.internal:4222",
			want:      "nats://nats-1.internal:4222",
			forbidden: []string{"tok_secret_value"},
		},
		{
			name:      "redis with password only and db path",
			input:     "redis://:valkeypass@valkey.internal:6379/2",
			want:      "redis://valkey.internal:6379/2",
			forbidden: []string{"valkeypass"},
		},
		{
			name:      "rediss with user password and ipv6 host",
			input:     "rediss://default:p4ss@[::1]:6379/0",
			want:      "rediss://[::1]:6379/0",
			forbidden: []string{"default", "p4ss"},
		},
		{
			name:      "sensitive query parameters",
			input:     "redis://valkey.internal:6379/0?password=s3cr3t&timeout=5s&token=abc123",
			want:      "redis://valkey.internal:6379/0?password=redacted&timeout=5s&token=redacted",
			forbidden: []string{"s3cr3t", "abc123"},
		},
		{
			name:      "malformed percent encoding in password",
			input:     "nats://user:bad%zzpass@nats-1.internal:4222",
			want:      "nats://nats-1.internal:4222",
			forbidden: []string{"user", "bad%zzpass"},
		},
		{
			name:      "unescaped at sign in password",
			input:     "nats://user:p@ssword@nats-1.internal:4222",
			want:      "nats://nats-1.internal:4222",
			forbidden: []string{"user", "p@ssword"},
		},
		{
			name:      "unescaped hash in password",
			input:     "nats://user:p#ssword@nats-1.internal:4222",
			want:      "nats://nats-1.internal:4222",
			forbidden: []string{"user", "p#ssword"},
		},
		{
			name:      "unescaped slash in password",
			input:     "nats://user:p/ssword@nats-1.internal:4222",
			want:      "nats://nats-1.internal:4222",
			forbidden: []string{"user", "p/ssword"},
		},
		{
			name:      "unescaped question mark in password",
			input:     "nats://user:p?ssword@nats-1.internal:4222",
			want:      "nats://nats-1.internal:4222",
			forbidden: []string{"user", "p?ssword"},
		},
		{
			name:      "bare host with userinfo",
			input:     "user:secret@valkey.internal:6379",
			want:      "valkey.internal:6379",
			forbidden: []string{"user", "secret"},
		},
		{
			name:      "bare host with userinfo and sensitive query param",
			input:     "user:secret@valkey.internal:6379?password=querysecret",
			want:      "valkey.internal:6379?password=redacted",
			forbidden: []string{"user", "secret", "querysecret"},
		},
		{
			name:      "key value dsn without scheme delegates to String",
			input:     "host=pg.internal user=alice@corp password=dsnsecret dbname=gannet",
			want:      "host=pg.internal user=alice@corp password=<redacted> dbname=gannet",
			forbidden: []string{"dsnsecret"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := URL(tt.input)
			assert.Equal(t, tt.want, got, "redacted URL should match expected")
			for _, secret := range tt.forbidden {
				assert.NotContains(t, got, secret, "redacted URL must not contain secret %q", secret)
			}
		})
	}
}

func TestURLList(t *testing.T) {
	raw := "nats://u1:p1@nats-1:4222, tls://u2:p2@nats-2:4222, nats://nats-3:4222"
	got := URLList(raw)

	assert.Equal(t, "nats://nats-1:4222,tls://nats-2:4222,nats://nats-3:4222", got)
	assert.NotContains(t, got, "u1")
	assert.NotContains(t, got, "p1")
	assert.NotContains(t, got, "u2")
	assert.NotContains(t, got, "p2")
	assert.Empty(t, URLList("   "))
}

func TestStringAndError(t *testing.T) {
	sentinel := errors.New("dial tcp: nats://svc:mysecret@nats-1:4222 and redis://:rpass@valkey:6379/0 failed")
	wrapped := fmt.Errorf("connect: %w", sentinel)

	sanitized := Error(wrapped)
	require.NotNil(t, sanitized)
	assert.ErrorIs(t, sanitized, sentinel, "sanitized error must preserve Unwrap chain")
	assert.NotContains(t, sanitized.Error(), "mysecret")
	assert.NotContains(t, sanitized.Error(), "rpass")
	assert.Contains(t, sanitized.Error(), "nats://nats-1:4222")
	assert.Contains(t, sanitized.Error(), "redis://valkey:6379/0")

	t.Run("sensitive query parameters in arbitrary text", func(t *testing.T) {
		msg := String("connect redis://valkey:6379/0?password=qsecret&token=tok999&timeout=2s failed")
		assert.NotContains(t, msg, "qsecret")
		assert.NotContains(t, msg, "tok999")
		assert.Contains(t, msg, "password=redacted")
		assert.Contains(t, msg, "token=redacted")
		assert.Contains(t, msg, "timeout=2s")
	})

	t.Run("userinfo containing quotes in arbitrary text", func(t *testing.T) {
		msg := String(`dial nats://user:p"a'ss@nats-1:4222 failed`)
		assert.NotContains(t, msg, `p"a'ss`)
		assert.NotContains(t, msg, "user")
		assert.Contains(t, msg, "nats://nats-1:4222")
	})

	t.Run("libpq dsn passwords with escaped quotes and spaces", func(t *testing.T) {
		quoted := String(`host=pg.internal user=gannet password='p\'a''ss secretval' dbname=gannet`)
		assert.NotContains(t, quoted, "secretval")
		assert.NotContains(t, quoted, "p\\'a")
		assert.Contains(t, quoted, "password=<redacted>")
		assert.Contains(t, quoted, "dbname=gannet")

		escapedSpace := String(`host=pg.internal user=gannet password=my\ secret\ tokenval dbname=gannet`)
		assert.NotContains(t, escapedSpace, "secret")
		assert.NotContains(t, escapedSpace, "tokenval")
		assert.Contains(t, escapedSpace, "password=<redacted>")
		assert.Contains(t, escapedSpace, "dbname=gannet")
	})

	assert.Nil(t, Error(nil))
	assert.Empty(t, ErrorString(nil))
}
