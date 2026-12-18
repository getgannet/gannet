package eventstreaming

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateConfig(t *testing.T) {
	strict := ValidationOptions{AllowInsecureHTTP: false}
	insecure := ValidationOptions{AllowInsecureHTTP: true}

	tests := []struct {
		name     string
		platform Platform
		cfg      map[string]string
		opts     ValidationOptions
		wantErr  string
	}{
		{
			name:     "valid datadog with api_url",
			platform: PlatformDatadog,
			cfg: map[string]string{
				"api_key": "dd-key-123",
				"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
			},
			opts: strict,
		},
		{
			name:     "valid datadog with site",
			platform: PlatformDatadog,
			cfg: map[string]string{
				"api_key": "dd-key-123",
				"site":    "datadoghq.com",
			},
			opts: strict,
		},
		{
			name:     "datadog rejects http when strict",
			platform: PlatformDatadog,
			cfg: map[string]string{
				"api_key": "dd-key-123",
				"api_url": "http://localhost:8080/logs",
			},
			opts:    strict,
			wantErr: "https",
		},
		{
			name:     "datadog allows http when opted in",
			platform: PlatformDatadog,
			cfg: map[string]string{
				"api_key": "dd-key-123",
				"api_url": "http://127.0.0.1:8080/logs",
			},
			opts: insecure,
		},
		{
			name:     "datadog rejects masked api_key",
			platform: PlatformDatadog,
			cfg: map[string]string{
				"api_key": MaskedValue,
				"site":    "datadoghq.com",
			},
			opts:    strict,
			wantErr: "masked",
		},
		{
			name:     "valid s3 dashboard keys",
			platform: PlatformS3,
			cfg: map[string]string{
				"bucket_name": "audit-events",
				"region":      "eu-central-1",
				"access_key":  "AKIAEXAMPLE",
				"secret_key":  "super-secret",
			},
			opts: strict,
		},
		{
			name:     "valid s3 openapi alias keys",
			platform: PlatformS3,
			cfg: map[string]string{
				"bucket_name":       "audit-events",
				"region":            "us-east-1",
				"access_key_id":     "AKIAEXAMPLE",
				"secret_access_key": "super-secret",
				"endpoint":          "https://s3.custom.example.com",
			},
			opts: strict,
		},
		{
			name:     "s3 rejects invalid region",
			platform: PlatformS3,
			cfg: map[string]string{
				"bucket_name": "audit-events",
				"region":      "us-east-1/evil",
				"access_key":  "AKIAEXAMPLE",
				"secret_key":  "super-secret",
			},
			opts:    strict,
			wantErr: "region",
		},
		{
			name:     "valid firehose",
			platform: PlatformFirehose,
			cfg: map[string]string{
				"stream_name": "gannet-audit",
				"region":      "us-west-2",
				"access_key":  "AKIAEXAMPLE",
				"secret_key":  "super-secret",
			},
			opts: strict,
		},
		{
			name:     "valid generic_http with headers and template",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url":           "https://siem.example.com/ingest",
				"headers":       `{"Authorization":"Bearer tok123","X-Source":"gannet"}`,
				"body_template": `{"id":"{{.ID}}","msg":"{{.Message}}"}`,
			},
			opts: strict,
		},
		{
			name:     "generic_http rejects userinfo in URL",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url": "https://user:pass@siem.example.com/ingest",
			},
			opts:    strict,
			wantErr: "credentials",
		},
		{
			name:     "generic_http rejects CRLF in header value",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url":     "https://siem.example.com/ingest",
				"headers": "{\"X-Test\":\"ok\\r\\nEvil: 1\"}",
			},
			opts:    strict,
			wantErr: "invalid characters",
		},
		{
			name:     "generic_http rejects invalid template",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url":           "https://siem.example.com/ingest",
				"body_template": `{"id":"{{.ID"}`,
			},
			opts:    strict,
			wantErr: "body_template",
		},
		{
			name:     "unsupported platform",
			platform: Platform("splunk"),
			cfg:      map[string]string{"url": "https://example.com"},
			opts:     strict,
			wantErr:  "unsupported",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateConfig(tc.platform, tc.cfg, tc.opts)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestMaskConfig(t *testing.T) {
	t.Run("datadog masks api_key and preserves api_url", func(t *testing.T) {
		masked := MaskConfig(PlatformDatadog, map[string]string{
			"api_key": "secret-dd-key",
			"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
			"site":    "datadoghq.eu",
		})
		assert.Equal(t, MaskedValue, masked["api_key"])
		assert.Equal(t, "https://http-intake.logs.datadoghq.eu/api/v2/logs", masked["api_url"])
		assert.Equal(t, "datadoghq.eu", masked["site"])
	})

	t.Run("s3 masks secret keys and preserves region and bucket", func(t *testing.T) {
		masked := MaskConfig(PlatformS3, map[string]string{
			"bucket_name":       "my-bucket",
			"region":            "eu-west-1",
			"access_key":        "AKIA1234",
			"secret_key":        "raw-secret",
			"secret_access_key": "raw-secret-2",
			"session_token":     "raw-token",
			"endpoint":          "https://s3.example.com",
		})
		assert.Equal(t, "my-bucket", masked["bucket_name"])
		assert.Equal(t, "eu-west-1", masked["region"])
		assert.Equal(t, "AKIA1234", masked["access_key"])
		assert.Equal(t, "https://s3.example.com", masked["endpoint"])
		assert.Equal(t, MaskedValue, masked["secret_key"])
		assert.Equal(t, MaskedValue, masked["secret_access_key"])
		assert.Equal(t, MaskedValue, masked["session_token"])
	})

	t.Run("generic_http preserves scheme prefix on Authorization and masks sensitive headers", func(t *testing.T) {
		masked := MaskConfig(PlatformGenericHTTP, map[string]string{
			"url":           "https://siem.example.com/events",
			"headers":       `{"Authorization":"Bearer secret-jwt","X-API-Key":"my-api-key","X-Env":"production"}`,
			"body_template": `{"id":"{{.ID}}"}`,
		})
		assert.Equal(t, "https://siem.example.com/events", masked["url"])
		assert.Equal(t, `{"id":"{{.ID}}"}`, masked["body_template"])

		var hdrs map[string]string
		require.NoError(t, json.Unmarshal([]byte(masked["headers"]), &hdrs))
		assert.Equal(t, "Bearer ****", hdrs["Authorization"])
		assert.Equal(t, MaskedValue, hdrs["X-API-Key"])
		assert.Equal(t, "production", hdrs["X-Env"])
	})

	t.Run("generic_http masks Basic Authorization preserving Basic prefix", func(t *testing.T) {
		masked := MaskConfig(PlatformGenericHTTP, map[string]string{
			"url":     "https://siem.example.com/events",
			"headers": `{"Authorization":"Basic dXNlcjpwYXNz"}`,
		})
		var hdrs map[string]string
		require.NoError(t, json.Unmarshal([]byte(masked["headers"]), &hdrs))
		assert.Equal(t, "Basic ****", hdrs["Authorization"])
	})
}

func TestMergeConfig(t *testing.T) {
	t.Run("preserves datadog secret when omitted or sent masked", func(t *testing.T) {
		existing := map[string]string{
			"api_key": "real-api-key",
			"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
		}

		mergedMasked, err := MergeConfig(PlatformDatadog, existing, map[string]string{
			"api_key": MaskedValue,
			"api_url": "https://http-intake.logs.datadoghq.com/api/v2/logs",
		})
		require.NoError(t, err)
		assert.Equal(t, "real-api-key", mergedMasked["api_key"])
		assert.Equal(t, "https://http-intake.logs.datadoghq.com/api/v2/logs", mergedMasked["api_url"])

		mergedOmitted, err := MergeConfig(PlatformDatadog, existing, map[string]string{
			"api_url": "https://http-intake.logs.us3.datadoghq.com/api/v2/logs",
		})
		require.NoError(t, err)
		assert.Equal(t, "real-api-key", mergedOmitted["api_key"])
		assert.Equal(t, "https://http-intake.logs.us3.datadoghq.com/api/v2/logs", mergedOmitted["api_url"])
	})

	t.Run("preserves masked generic_http headers and allows header removal", func(t *testing.T) {
		existing := map[string]string{
			"url":           "https://siem.example.com/v1",
			"headers":       `{"Authorization":"Bearer real-token","X-API-Key":"real-key","X-Env":"prod"}`,
			"body_template": `{"id":"{{.ID}}"}`,
		}

		// Simulate dashboard saving after editing URL while masked headers round-trip.
		merged, err := MergeConfig(PlatformGenericHTTP, existing, map[string]string{
			"url":           "https://siem.example.com/v2",
			"headers":       `{"Authorization":"Bearer ****","X-API-Key":"****","X-Env":"staging"}`,
			"body_template": "",
		})
		require.NoError(t, err)
		assert.Equal(t, "https://siem.example.com/v2", merged["url"])
		assert.Equal(t, "", merged["body_template"], "explicit empty body_template should clear it")

		var hdrs map[string]string
		require.NoError(t, json.Unmarshal([]byte(merged["headers"]), &hdrs))
		assert.Equal(t, "Bearer real-token", hdrs["Authorization"])
		assert.Equal(t, "real-key", hdrs["X-API-Key"])
		assert.Equal(t, "staging", hdrs["X-Env"])

		// Removing Authorization header in PUT should not restore it.
		mergedRemoved, err := MergeConfig(PlatformGenericHTTP, existing, map[string]string{
			"url":     "https://siem.example.com/v2",
			"headers": `{"X-Env":"prod"}`,
		})
		require.NoError(t, err)
		hdrs = nil
		require.NoError(t, json.Unmarshal([]byte(mergedRemoved["headers"]), &hdrs))
		_, hasAuth := hdrs["Authorization"]
		assert.False(t, hasAuth)
		assert.Equal(t, "prod", hdrs["X-Env"])
	})

	t.Run("empty incoming config preserves existing config", func(t *testing.T) {
		existing := map[string]string{"api_key": "secret", "site": "datadoghq.com"}
		merged, err := MergeConfig(PlatformDatadog, existing, nil)
		require.NoError(t, err)
		assert.Equal(t, existing, merged)
	})
}
