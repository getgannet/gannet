package notifications

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChannelValidate_Email(t *testing.T) {
	t.Run("valid emails deduplicated", func(t *testing.T) {
		ch := &Channel{
			Type:       ChannelTypeEmail,
			Enabled:    true,
			EventTypes: []EventType{EventUserJoin, EventUserJoin},
			Target: &ChannelTarget{
				Email: &EmailTarget{
					Emails: []string{"admin@example.com", "ADMIN@example.com", "ops@example.com"},
				},
			},
		}

		require.NoError(t, ch.Validate(ValidationOptions{}))
		assert.Equal(t, []string{"admin@example.com", "ops@example.com"}, ch.Target.Email.Emails)
		assert.Equal(t, []EventType{EventUserJoin}, ch.EventTypes)
	})

	t.Run("rejects CRLF injection in email", func(t *testing.T) {
		ch := &Channel{
			Type: ChannelTypeEmail,
			Target: &ChannelTarget{
				Email: &EmailTarget{
					Emails: []string{"admin@example.com\r\nBcc: attacker@evil.test"},
				},
			},
		}

		err := ch.Validate(ValidationOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "line break")
	})

	t.Run("rejects display name email wrapper", func(t *testing.T) {
		ch := &Channel{
			Type: ChannelTypeEmail,
			Target: &ChannelTarget{
				Email: &EmailTarget{
					Emails: []string{"Admin <admin@example.com>"},
				},
			},
		}

		err := ch.Validate(ValidationOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "plain address")
	})

	t.Run("allows empty target for default channel", func(t *testing.T) {
		ch := &Channel{
			Type:       ChannelTypeEmail,
			Enabled:    false,
			EventTypes: []EventType{EventPeerAdd},
		}

		require.NoError(t, ch.Validate(ValidationOptions{}))
		assert.False(t, ch.HasDeliveryTarget())
	})
}

func TestChannelValidate_Webhook(t *testing.T) {
	t.Run("requires https by default", func(t *testing.T) {
		ch := &Channel{
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{URL: "http://hooks.example.com/events"},
			},
		}

		err := ch.Validate(ValidationOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "https")

		require.NoError(t, ch.Validate(ValidationOptions{AllowInsecureHTTP: true}))
	})

	t.Run("rejects header CRLF injection", func(t *testing.T) {
		ch := &Channel{
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL: "https://hooks.example.com/events",
					Headers: map[string]string{
						"X-Custom": "ok\r\nX-Injected: bad",
					},
				},
			},
		}

		err := ch.Validate(ValidationOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "line break")
	})

	t.Run("rejects invalid header name", func(t *testing.T) {
		ch := &Channel{
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL: "https://hooks.example.com/events",
					Headers: map[string]string{
						"Bad Header": "value",
					},
				},
			},
		}

		err := ch.Validate(ValidationOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid HTTP header name")
	})

	t.Run("rejects case-insensitive duplicate headers and oversized URL/header values", func(t *testing.T) {
		chDup := &Channel{
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL: "https://hooks.example.com/events",
					Headers: map[string]string{
						"Authorization": "Bearer one",
						"authorization": "Bearer two",
					},
				},
			},
		}
		err := chDup.Validate(ValidationOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "duplicate HTTP header")

		longURL := "https://hooks.example.com/" + string(make([]byte, MaxURLLength))
		chLongURL := &Channel{
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{URL: longURL},
			},
		}
		require.Error(t, chLongURL.Validate(ValidationOptions{}))

		chLongHeader := &Channel{
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL:     "https://hooks.example.com/events",
					Headers: map[string]string{"X-Big": string(make([]byte, MaxHeaderValueLength+1))},
				},
			},
		}
		require.Error(t, chLongHeader.Validate(ValidationOptions{}))
	})
}

func TestChannelValidate_Slack(t *testing.T) {
	t.Run("accepts hooks.slack.com incoming webhook", func(t *testing.T) {
		ch := &Channel{
			Type: ChannelTypeSlack,
			Target: &ChannelTarget{
				Slack: &SlackTarget{
					URL: "https://hooks.slack.com/services/T111/B222/test-token-placeholder",
				},
			},
		}

		require.NoError(t, ch.Validate(ValidationOptions{}))
	})

	t.Run("rejects non-slack host", func(t *testing.T) {
		ch := &Channel{
			Type: ChannelTypeSlack,
			Target: &ChannelTarget{
				Slack: &SlackTarget{
					URL: "https://evil.example.com/services/T000/B000/XXXX",
				},
			},
		}

		err := ch.Validate(ValidationOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "hooks.slack.com")
	})

	t.Run("accepts slack chat.postMessage API with token and channel", func(t *testing.T) {
		ch := &Channel{
			Type: ChannelTypeSlack,
			Target: &ChannelTarget{
				Slack: &SlackTarget{
					URL:     "https://slack.com/api/chat.postMessage",
					Token:   "xoxb-secret-token",
					Channel: "#security-alerts",
				},
			},
		}

		require.NoError(t, ch.Validate(ValidationOptions{}))
	})

	t.Run("rejects slack chat.postMessage without token", func(t *testing.T) {
		ch := &Channel{
			Type: ChannelTypeSlack,
			Target: &ChannelTarget{
				Slack: &SlackTarget{
					URL:     "https://slack.com/api/chat.postMessage",
					Channel: "#security-alerts",
				},
			},
		}

		err := ch.Validate(ValidationOptions{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bot token")
	})

	t.Run("rejects dot segments, non-443 ports, and missing token paths", func(t *testing.T) {
		badURLs := []string{
			"https://hooks.slack.com/services/T111/B222/../SECRET",
			"https://hooks.slack.com:8443/services/T111/B222/SECRET",
			"https://hooks.slack.com/services/T111",
			"https://hooks.slack.com/workflows/",
			"https://hooks.slack.com/workflows/T111",
			"https://hooks.slack.com/triggers/",
			"https://hooks.slack.com/triggers/T111",
		}
		for _, u := range badURLs {
			ch := &Channel{
				Type:   ChannelTypeSlack,
				Target: &ChannelTarget{Slack: &SlackTarget{URL: u}},
			}
			assert.Error(t, ch.Validate(ValidationOptions{}), "URL %q must be rejected", u)
		}
	})
}

func TestChannelMaskingAndSecretMerge(t *testing.T) {
	t.Run("webhook headers masked and preserved on update", func(t *testing.T) {
		stored := &Channel{
			ID:      "ch-1",
			Type:    ChannelTypeWebhook,
			Enabled: true,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL: "https://hooks.example.com/audit",
					Headers: map[string]string{
						"Authorization": "Bearer super-secret-jwt",
						"X-API-Key":     "my-secret-key",
					},
				},
			},
		}

		masked := stored.MaskedCopy()
		require.NotNil(t, masked.Target.Webhook)
		assert.Equal(t, "Bearer ****", masked.Target.Webhook.Headers["Authorization"])
		assert.Equal(t, "****", masked.Target.Webhook.Headers["X-API-Key"])
		// Original must remain unmutated.
		assert.Equal(t, "Bearer super-secret-jwt", stored.Target.Webhook.Headers["Authorization"])

		// Round-trip PUT with masked values preserves secrets while accepting new headers.
		update := masked.Copy()
		update.Target.Webhook.Headers["X-New"] = "fresh-value"
		require.NoError(t, update.MergeSecretsFrom(stored))

		assert.Equal(t, "Bearer super-secret-jwt", update.Target.Webhook.Headers["Authorization"])
		assert.Equal(t, "my-secret-key", update.Target.Webhook.Headers["X-API-Key"])
		assert.Equal(t, "fresh-value", update.Target.Webhook.Headers["X-New"])
	})

	t.Run("rejects changing webhook URL while reusing masked credentials", func(t *testing.T) {
		stored := &Channel{
			ID:   "ch-exfil",
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL: "https://hooks.example.com/audit",
					Headers: map[string]string{
						"Authorization": "Bearer super-secret-jwt",
					},
				},
			},
		}

		attempt := &Channel{
			ID:   "ch-exfil",
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL: "https://attacker.example.com/steal",
					Headers: map[string]string{
						"Authorization": "Bearer ****",
					},
				},
			},
		}
		err := attempt.MergeSecretsFrom(stored)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "changing webhook URL")
		assert.Equal(t, "Bearer ****", attempt.Target.Webhook.Headers["Authorization"], "secret must not be copied to new URL")

		// Supplying brand-new credentials for the new URL succeeds cleanly.
		validMove := &Channel{
			ID:   "ch-exfil",
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL: "https://new-siem.example.com/ingest",
					Headers: map[string]string{
						"Authorization": "Bearer brand-new-token",
					},
				},
			},
		}
		require.NoError(t, validMove.MergeSecretsFrom(stored))
		assert.Equal(t, "Bearer brand-new-token", validMove.Target.Webhook.Headers["Authorization"])
	})

	t.Run("masks username-only URL credentials", func(t *testing.T) {
		assert.Equal(t, "https://****@hooks.example.com/events", MaskURLCredentials("https://secret-token@hooks.example.com/events"))
		assert.Equal(t, "https://user:****@hooks.example.com/events", MaskURLCredentials("https://user:secret-pass@hooks.example.com/events"))
	})

	t.Run("webhook Basic auth masked and preserved when dashboard submits Basic ****", func(t *testing.T) {
		stored := &Channel{
			ID:   "ch-basic",
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL: "https://hooks.example.com/basic",
					Headers: map[string]string{
						"Authorization": "Basic dXNlcjpwYXNz",
					},
				},
			},
		}

		masked := stored.MaskedCopy()
		assert.Equal(t, "Basic ****", masked.Target.Webhook.Headers["Authorization"])

		update := &Channel{
			ID:   "ch-basic",
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL: "https://hooks.example.com/basic",
					Headers: map[string]string{
						"Authorization": "Basic ****",
					},
				},
			},
		}
		require.NoError(t, update.MergeSecretsFrom(stored))
		assert.Equal(t, "Basic dXNlcjpwYXNz", update.Target.Webhook.Headers["Authorization"])
	})

	t.Run("webhook update omitting headers preserves stored headers while empty map clears them", func(t *testing.T) {
		stored := &Channel{
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL:     "https://hooks.example.com/audit",
					Headers: map[string]string{"X-Secret": "keep-me"},
				},
			},
		}

		omitted := &Channel{
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{URL: "https://hooks.example.com/audit"},
			},
		}
		require.NoError(t, omitted.MergeSecretsFrom(stored))
		assert.Equal(t, "keep-me", omitted.Target.Webhook.Headers["X-Secret"])

		cleared := &Channel{
			Type: ChannelTypeWebhook,
			Target: &ChannelTarget{
				Webhook: &WebhookTarget{
					URL:     "https://hooks.example.com/audit",
					Headers: map[string]string{},
				},
			},
		}
		require.NoError(t, cleared.MergeSecretsFrom(stored))
		assert.Empty(t, cleared.Target.Webhook.Headers)
	})

	t.Run("slack incoming webhook URL masked including trailing slash and preserved on update", func(t *testing.T) {
		realURL := "https://hooks.slack.com/services/T11111111/B22222222/SECRETTOKEN999"
		stored := &Channel{
			Type:    ChannelTypeSlack,
			Enabled: true,
			Target: &ChannelTarget{
				Slack: &SlackTarget{URL: realURL},
			},
		}

		masked := stored.MaskedCopy()
		assert.Equal(t, "https://hooks.slack.com/services/T11111111/B22222222/****", masked.Target.Slack.URL)
		assert.Equal(t, "https://hooks.slack.com/services/T11111111/B22222222/****", MaskSlackURL(realURL+"/"))

		update := masked.Copy()
		update.EventTypes = []EventType{EventUserJoin}
		require.NoError(t, update.MergeSecretsFrom(stored))
		assert.Equal(t, realURL, update.Target.Slack.URL)

		// Changing Slack URL while reusing masked token must be rejected.
		exfilSlack := &Channel{
			Type: ChannelTypeSlack,
			Target: &ChannelTarget{
				Slack: &SlackTarget{
					URL:   "https://hooks.slack.com/services/T999/B999/NEWSEC",
					Token: MaskValue,
				},
			},
		}
		require.Error(t, exfilSlack.MergeSecretsFrom(stored))
	})
}

func TestChannelRequestJSONRoundTrip(t *testing.T) {
	body := `{"type":"webhook","enabled":true,"event_types":["user.join"],"target":{"url":"https://hooks.example.com/nb","headers":{"Authorization":"Bearer tok"}}}`
	var req ChannelRequest
	require.NoError(t, json.Unmarshal([]byte(body), &req))

	ch, err := req.ToChannel()
	require.NoError(t, err)
	require.NotNil(t, ch.Target)
	require.NotNil(t, ch.Target.Webhook)
	assert.Equal(t, "https://hooks.example.com/nb", ch.Target.Webhook.URL)
	assert.Equal(t, "Bearer tok", ch.Target.Webhook.Headers["Authorization"])

	resp := ch.ToAPIResponse()
	raw, err := json.Marshal(resp)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "Bearer tok")
	assert.Contains(t, string(raw), "Bearer ****")
}

func TestChannelMasking_NonSecretHeadersUnmaskedAndURLUpdateAllowed(t *testing.T) {
	stored := &Channel{
		ID:      "ch-nonsec",
		Type:    ChannelTypeWebhook,
		Enabled: true,
		Target: &ChannelTarget{
			Webhook: &WebhookTarget{
				URL: "https://hooks.example.com/old",
				Headers: map[string]string{
					"X-Team":       "security",
					"Content-Type": "application/json",
				},
			},
		},
	}

	masked := stored.MaskedCopy()
	require.NotNil(t, masked.Target.Webhook)
	assert.Equal(t, "security", masked.Target.Webhook.Headers["X-Team"])
	assert.Equal(t, "application/json", masked.Target.Webhook.Headers["Content-Type"])

	// Changing URL when only non-secret headers exist must succeed cleanly.
	update := masked.Copy()
	update.Target.Webhook.URL = "https://hooks.example.com/new"
	require.NoError(t, update.MergeSecretsFrom(stored))
	assert.Equal(t, "https://hooks.example.com/new", update.Target.Webhook.URL)
	assert.Equal(t, "security", update.Target.Webhook.Headers["X-Team"])
}
