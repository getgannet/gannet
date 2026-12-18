package manager

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
)

// SlackSender delivers audit notifications to Slack via Incoming Webhooks or
// the Slack Web API chat.postMessage endpoint.
type SlackSender struct {
	client *http.Client
	opts   notifications.ValidationOptions
}

// NewSlackSender creates a SlackSender with the given timeout and validation policy.
// An optional custom client may be supplied for testing.
func NewSlackSender(timeout time.Duration, opts notifications.ValidationOptions, client *http.Client) *SlackSender {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
			CheckRedirect: refuseRedirects,
		}
	}
	return &SlackSender{
		client: client,
		opts:   opts,
	}
}

type slackMessage struct {
	Channel string       `json:"channel,omitempty"`
	Text    string       `json:"text"`
	Blocks  []slackBlock `json:"blocks,omitempty"`
}

type slackBlock struct {
	Type     string       `json:"type"`
	Text     *slackText   `json:"text,omitempty"`
	Fields   []*slackText `json:"fields,omitempty"`
	Elements []*slackText `json:"elements,omitempty"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type slackAPIResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Send delivers payload to the Slack webhook or chat.postMessage endpoint configured on channel.
func (s *SlackSender) Send(ctx context.Context, channel *notifications.Channel, payload *notifications.NotificationPayload) error {
	if channel.Target == nil || channel.Target.Slack == nil || channel.Target.Slack.URL == "" {
		return newPermanentError(errors.New("slack channel target URL is not configured"))
	}

	target := channel.Target.Slack
	if err := notifications.ValidateSlackURL(target.URL, s.opts); err != nil {
		return newPermanentError(err)
	}
	if err := notifications.ValidateHeaders(target.Headers); err != nil {
		return newPermanentError(err)
	}

	isAPI := notifications.IsSlackAPITarget(target.URL)
	msg := buildSlackMessage(payload, target.Channel, isAPI)
	body, err := json.Marshal(msg)
	if err != nil {
		return newPermanentError(fmt.Errorf("marshal slack payload: %w", err))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, bytes.NewReader(body))
	if err != nil {
		return newPermanentError(sanitizeTransportError("create slack request", err))
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", notificationUserAgent)
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}
	if target.Token != "" && req.Header.Get("Authorization") == "" {
		req.Header.Set("Authorization", "Bearer "+target.Token)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return newRetryableError(sanitizeTransportError("send slack request", err))
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseReadBytes))
	if err := classifyHTTPStatus("slack", resp.StatusCode); err != nil {
		return err
	}

	if isAPI {
		var apiResp slackAPIResponse
		if err := json.Unmarshal(respBytes, &apiResp); err != nil {
			return newRetryableError(fmt.Errorf("parse slack API response: %w", err))
		}
		if !apiResp.OK {
			if apiResp.Error == "ratelimited" || apiResp.Error == "internal_error" || apiResp.Error == "service_unavailable" {
				return newRetryableError(fmt.Errorf("slack API error: %s", apiResp.Error))
			}
			return newPermanentError(fmt.Errorf("slack API error: %s", apiResp.Error))
		}
	}

	return nil
}

func buildSlackMessage(payload *notifications.NotificationPayload, channel string, includeChannel bool) slackMessage {
	title := sanitizeSingleLine(payload.Message)
	if title == "" {
		title = sanitizeSingleLine(string(payload.EventType))
	}

	fallback := fmt.Sprintf("[Gannet] %s (%s) on account %s", title, payload.EventType, payload.AccountID)

	fields := []*slackText{
		{Type: "mrkdwn", Text: fmt.Sprintf("*Event:*\n`%s`", payload.EventType)},
		{Type: "mrkdwn", Text: fmt.Sprintf("*Account:*\n`%s`", payload.AccountID)},
		{Type: "mrkdwn", Text: fmt.Sprintf("*Time:*\n%s", payload.Timestamp.UTC().Format(time.RFC3339))},
	}
	if payload.InitiatorID != "" {
		fields = append(fields, &slackText{
			Type: "mrkdwn",
			Text: fmt.Sprintf("*Initiator:*\n`%s`", payload.InitiatorID),
		})
	}
	if payload.TargetID != "" {
		fields = append(fields, &slackText{
			Type: "mrkdwn",
			Text: fmt.Sprintf("*Target:*\n`%s`", payload.TargetID),
		})
	}

	blocks := []slackBlock{
		{
			Type: "header",
			Text: &slackText{
				Type: "plain_text",
				Text: title,
			},
		},
		{
			Type:   "section",
			Fields: fields,
		},
	}

	if len(payload.Meta) > 0 {
		keys := make([]string, 0, len(payload.Meta))
		for k := range payload.Meta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("*%s:* %v", k, payload.Meta[k]))
		}
		blocks = append(blocks, slackBlock{
			Type: "context",
			Elements: []*slackText{
				{
					Type: "mrkdwn",
					Text: strings.Join(parts, " | "),
				},
			},
		})
	}

	msg := slackMessage{
		Text:   fallback,
		Blocks: blocks,
	}
	if includeChannel && channel != "" {
		msg.Channel = channel
	}
	return msg
}
