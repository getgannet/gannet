package eventstreaming

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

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
			name:     "s3 rejects bucket_name with URL metacharacters or dotdot",
			platform: PlatformS3,
			cfg: map[string]string{
				"bucket_name": "audit..bucket?foo=1",
				"region":      "us-east-1",
				"access_key":  "AKIAEXAMPLE",
				"secret_key":  "super-secret",
			},
			opts:    strict,
			wantErr: "bucket_name",
		},
		{
			name:     "s3 rejects masked session_token",
			platform: PlatformS3,
			cfg: map[string]string{
				"bucket_name":   "audit-events",
				"region":        "us-east-1",
				"access_key":    "AKIAEXAMPLE",
				"secret_key":    "super-secret",
				"session_token": MaskedValue,
			},
			opts:    strict,
			wantErr: "session_token",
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
			name:     "valid firehose with delivery_stream_name alias",
			platform: PlatformFirehose,
			cfg: map[string]string{
				"delivery_stream_name": "gannet-audit",
				"region":               "us-west-2",
				"access_key":           "AKIAEXAMPLE",
				"secret_key":           "super-secret",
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
			name:     "generic_http rejects masked sensitive header on create",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url":     "https://siem.example.com/ingest",
				"headers": `{"Authorization":"Bearer ****"}`,
			},
			opts:    strict,
			wantErr: "masked placeholder",
		},
		{
			name:     "generic_http rejects masked x-auth header on create",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url":     "https://siem.example.com/ingest",
				"headers": `{"X-Auth":"****"}`,
			},
			opts:    strict,
			wantErr: "masked placeholder",
		},
		{
			name:     "generic_http rejects oversized headers",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url":     "https://siem.example.com/ingest",
				"headers": `{"X-Big":"` + strings.Repeat("a", maxHeaderValueBytes+1) + `"}`,
			},
			opts:    strict,
			wantErr: "maximum length",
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
			name:     "generic_http rejects recursive sub-template definition",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url":           "https://siem.example.com/ingest",
				"body_template": `{{define "a"}}{{template "a" .}}{{end}}{{template "a" .}}`,
			},
			opts:    strict,
			wantErr: "sub-template",
		},
		{
			name:     "generic_http rejects nested template invocation",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url":           "https://siem.example.com/ingest",
				"body_template": `{{if .ID}}{{template "event_body" .}}{{end}}`,
			},
			opts:    strict,
			wantErr: "template invocations",
		},
		{
			name:     "generic_http rejects oversized body_template",
			platform: PlatformGenericHTTP,
			cfg: map[string]string{
				"url":           "https://siem.example.com/ingest",
				"body_template": strings.Repeat("x", maxBodyTemplateBytes+1),
			},
			opts:    strict,
			wantErr: "maximum size",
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
			"headers":       `{"Authorization":"Bearer secret-jwt","X-API-Key":"my-api-key","X-Auth":"auth-val","X-Access-Key":"ak-val","X-Api_Key":"ak2-val","X-Env":"production"}`,
			"body_template": `{"id":"{{.ID}}"}`,
		})
		assert.Equal(t, "https://siem.example.com/events", masked["url"])
		assert.Equal(t, `{"id":"{{.ID}}"}`, masked["body_template"])

		var hdrs map[string]string
		require.NoError(t, json.Unmarshal([]byte(masked["headers"]), &hdrs))
		assert.Equal(t, "Bearer ****", hdrs["Authorization"])
		assert.Equal(t, MaskedValue, hdrs["X-API-Key"])
		assert.Equal(t, MaskedValue, hdrs["X-Auth"])
		assert.Equal(t, MaskedValue, hdrs["X-Access-Key"])
		assert.Equal(t, MaskedValue, hdrs["X-Api_Key"])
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
	t.Run("preserves datadog secret when destination is unchanged", func(t *testing.T) {
		existing := map[string]string{
			"api_key": "real-api-key",
			"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
		}

		mergedMasked, err := MergeConfig(PlatformDatadog, existing, map[string]string{
			"api_key": MaskedValue,
			"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
		})
		require.NoError(t, err)
		assert.Equal(t, "real-api-key", mergedMasked["api_key"])
		assert.Equal(t, "https://http-intake.logs.datadoghq.eu/api/v2/logs", mergedMasked["api_url"])

		mergedOmitted, err := MergeConfig(PlatformDatadog, existing, map[string]string{
			"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
		})
		require.NoError(t, err)
		assert.Equal(t, "real-api-key", mergedOmitted["api_key"])
	})

	t.Run("blocks secret carryover when destination endpoint changes", func(t *testing.T) {
		// Datadog: masked api_key with changed api_url is rejected.
		existingDD := map[string]string{
			"api_key": "real-api-key",
			"api_url": "https://http-intake.logs.datadoghq.eu/api/v2/logs",
		}
		_, err := MergeConfig(PlatformDatadog, existingDD, map[string]string{
			"api_key": MaskedValue,
			"api_url": "https://attacker.example.com/logs",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "destination endpoint")

		// Datadog: omitted api_key with changed api_url does not copy existing api_key.
		mergedDD, err := MergeConfig(PlatformDatadog, existingDD, map[string]string{
			"api_url": "https://attacker.example.com/logs",
		})
		require.NoError(t, err)
		assert.Empty(t, mergedDD["api_key"], "stored api_key must not carry over to a new destination")
		assert.Error(t, ValidateConfig(PlatformDatadog, mergedDD, ValidationOptions{}))

		// Datadog: changing api_url with a fresh api_key succeeds.
		mergedDDNew, err := MergeConfig(PlatformDatadog, existingDD, map[string]string{
			"api_key": "new-api-key",
			"api_url": "https://http-intake.logs.datadoghq.com/api/v2/logs",
		})
		require.NoError(t, err)
		assert.Equal(t, "new-api-key", mergedDDNew["api_key"])

		// Generic HTTP: masked Authorization header with changed url is rejected.
		existingHTTP := map[string]string{
			"url":     "https://siem.example.com/v1",
			"headers": `{"Authorization":"Bearer real-token","X-API-Key":"real-key"}`,
		}
		_, err = MergeConfig(PlatformGenericHTTP, existingHTTP, map[string]string{
			"url":     "https://attacker.example.com/v2",
			"headers": `{"Authorization":"Bearer ****","X-API-Key":"****"}`,
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "destination endpoint")

		// Generic HTTP: omitted headers with changed url does not copy existing headers.
		mergedHTTP, err := MergeConfig(PlatformGenericHTTP, existingHTTP, map[string]string{
			"url": "https://attacker.example.com/v2",
		})
		require.NoError(t, err)
		assert.Empty(t, mergedHTTP["headers"], "stored headers must not carry over to a new URL")

		// S3: changing endpoint with masked secret_key is rejected; omitting secret_key does not copy it.
		existingS3 := map[string]string{
			"bucket_name": "logs",
			"region":      "us-east-1",
			"access_key":  "AKIA1",
			"secret_key":  "real-aws-secret",
			"endpoint":    "https://s3.a.example.com",
		}
		_, err = MergeConfig(PlatformS3, existingS3, map[string]string{
			"bucket_name": "logs",
			"region":      "us-east-1",
			"access_key":  "AKIA1",
			"secret_key":  MaskedValue,
			"endpoint":    "https://s3.evil.example.com",
		})
		require.Error(t, err)
		mergedS3, err := MergeConfig(PlatformS3, existingS3, map[string]string{
			"endpoint": "https://s3.evil.example.com",
		})
		require.NoError(t, err)
		assert.Empty(t, mergedS3["secret_key"])
		assert.Empty(t, mergedS3["access_key"])
		assert.Error(t, ValidateConfig(PlatformS3, mergedS3, ValidationOptions{}))
	})

	t.Run("preserves masked generic_http headers on same URL and allows header removal", func(t *testing.T) {
		existing := map[string]string{
			"url":           "https://siem.example.com/v1",
			"headers":       `{"Authorization":"Bearer real-token","X-API-Key":"real-key","X-Env":"prod"}`,
			"body_template": `{"id":"{{.ID}}"}`,
		}

		// Simulate dashboard saving after editing non-secret header/body while keeping the same URL.
		merged, err := MergeConfig(PlatformGenericHTTP, existing, map[string]string{
			"url":           "https://siem.example.com/v1",
			"headers":       `{"Authorization":"Bearer ****","X-API-Key":"****","X-Env":"staging"}`,
			"body_template": "",
		})
		require.NoError(t, err)
		assert.Equal(t, "https://siem.example.com/v1", merged["url"])
		assert.Equal(t, "", merged["body_template"], "explicit empty body_template should clear it")

		var hdrs map[string]string
		require.NoError(t, json.Unmarshal([]byte(merged["headers"]), &hdrs))
		assert.Equal(t, "Bearer real-token", hdrs["Authorization"])
		assert.Equal(t, "real-key", hdrs["X-API-Key"])
		assert.Equal(t, "staging", hdrs["X-Env"])

		// Removing Authorization header in PUT should not restore it.
		mergedRemoved, err := MergeConfig(PlatformGenericHTTP, existing, map[string]string{
			"url":     "https://siem.example.com/v1",
			"headers": `{"X-Env":"prod"}`,
		})
		require.NoError(t, err)
		hdrs = nil
		require.NoError(t, json.Unmarshal([]byte(mergedRemoved["headers"]), &hdrs))
		_, hasAuth := hdrs["Authorization"]
		assert.False(t, hasAuth)
		assert.Equal(t, "prod", hdrs["X-Env"])
	})

	t.Run("allows explicitly clearing optional AWS session_token while preserving omitted or masked", func(t *testing.T) {
		existing := map[string]string{
			"bucket_name":   "logs",
			"region":        "us-east-1",
			"access_key":    "AKIA1",
			"secret_key":    "real-secret",
			"session_token": "temp-session-token",
		}

		// Omitted preserves session_token.
		mergedOmitted, err := MergeConfig(PlatformS3, existing, map[string]string{
			"bucket_name": "logs-2",
		})
		require.NoError(t, err)
		assert.Equal(t, "temp-session-token", mergedOmitted["session_token"])

		// Masked preserves session_token.
		mergedMasked, err := MergeConfig(PlatformS3, existing, map[string]string{
			"bucket_name":   "logs-2",
			"session_token": MaskedValue,
		})
		require.NoError(t, err)
		assert.Equal(t, "temp-session-token", mergedMasked["session_token"])

		// Explicit empty string clears session_token.
		mergedCleared, err := MergeConfig(PlatformS3, existing, map[string]string{
			"bucket_name":   "logs-2",
			"session_token": "",
		})
		require.NoError(t, err)
		assert.Equal(t, "", mergedCleared["session_token"])
	})

	t.Run("empty incoming config preserves existing config", func(t *testing.T) {
		existing := map[string]string{"api_key": "secret", "site": "datadoghq.com"}
		merged, err := MergeConfig(PlatformDatadog, existing, nil)
		require.NoError(t, err)
		assert.Equal(t, existing, merged)
	})
}

func TestValidateConfig_SSRFAndDatadogRegion(t *testing.T) {
	strict := ValidationOptions{}
	allowPrivate := ValidationOptions{AllowPrivateURLs: true}

	t.Run("blocks localhost, loopback, link-local metadata, and private IPs by default", func(t *testing.T) {
		for _, rawURL := range []string{
			"https://localhost/webhook",
			"https://127.0.0.1/webhook",
			"https://[::1]/webhook",
			"https://169.254.169.254/latest/meta-data/",
			"https://10.0.0.5/webhook",
			"https://192.168.1.10/webhook",
			"https://172.16.0.1/webhook",
			"https://[fd00::1]/webhook",
		} {
			err := ValidateConfig(PlatformGenericHTTP, map[string]string{"url": rawURL}, strict)
			require.Error(t, err, "expected SSRF validation error for %s", rawURL)
		}
	})

	t.Run("AllowPrivateURLs permits RFC1918 but still blocks localhost and link-local metadata", func(t *testing.T) {
		require.NoError(t, ValidateConfig(PlatformGenericHTTP, map[string]string{"url": "https://10.0.0.5/webhook"}, allowPrivate))
		require.Error(t, ValidateConfig(PlatformGenericHTTP, map[string]string{"url": "https://localhost/webhook"}, allowPrivate))
		require.Error(t, ValidateConfig(PlatformGenericHTTP, map[string]string{"url": "https://127.0.0.1/webhook"}, allowPrivate))
		require.Error(t, ValidateConfig(PlatformGenericHTTP, map[string]string{"url": "https://169.254.169.254/latest/meta-data/"}, allowPrivate))
	})

	t.Run("ResolveDatadogSite maps region shorthand and respects explicit site", func(t *testing.T) {
		for _, tc := range []struct {
			site   string
			region string
			want   string
		}{
			{"", "us", "datadoghq.com"},
			{"", "us1", "datadoghq.com"},
			{"", "eu", "datadoghq.eu"},
			{"", "eu1", "datadoghq.eu"},
			{"", "us3", "us3.datadoghq.com"},
			{"", "us5", "us5.datadoghq.com"},
			{"", "ap1", "ap1.datadoghq.com"},
			{"", "gov", "ddog-gov.com"},
			{"datadoghq.eu", "us3", "datadoghq.eu"},
		} {
			got, err := ResolveDatadogSite(tc.site, tc.region)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		}
		_, err := ResolveDatadogSite("", "")
		require.Error(t, err)
		_, err = ResolveDatadogSite("", "invalid-region")
		require.Error(t, err)
	})

	t.Run("S3 object key uses traffic EventID when numeric ID is zero", func(t *testing.T) {
		ev := StreamEvent{
			AccountID: "acc-1",
			EventID:   "evt-uuid-1234",
			Timestamp: time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC),
		}
		assert.Equal(t, "evt-uuid-1234", ev.CanonicalEventID())
		key := buildS3ObjectKey("logs", ev)
		assert.Contains(t, key, "-evt-uuid-1234-")
	})
}
