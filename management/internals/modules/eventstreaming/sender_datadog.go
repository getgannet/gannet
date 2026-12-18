package eventstreaming

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	datadogSource  = "gannet"
	datadogService = "gannet-management"
)

type datadogLogEntry struct {
	DDSource  string      `json:"ddsource"`
	Service   string      `json:"service"`
	Message   string      `json:"message"`
	Timestamp int64       `json:"timestamp"`
	Event     StreamEvent `json:"event"`
}

type datadogSender struct {
	client *http.Client
	opts   ValidationOptions
}

func newDatadogSender(client *http.Client, opts ValidationOptions) *datadogSender {
	return &datadogSender{
		client: client,
		opts:   opts,
	}
}

func (s *datadogSender) Send(ctx context.Context, integration *Integration, event StreamEvent) error {
	apiKey := strings.TrimSpace(integration.Config[cfgKeyAPIKey])
	if apiKey == "" || apiKey == MaskedValue {
		return &deliveryError{retryable: false, msg: "datadog api_key is missing"}
	}

	endpoint, err := resolveDatadogEndpoint(integration.Config, s.opts)
	if err != nil {
		return &deliveryError{retryable: false, msg: "invalid datadog endpoint", cause: err}
	}

	entries := []datadogLogEntry{
		{
			DDSource:  datadogSource,
			Service:   datadogService,
			Message:   event.Message,
			Timestamp: event.Timestamp.UTC().UnixMilli(),
			Event:     event,
		},
	}

	payload, err := json.Marshal(entries)
	if err != nil {
		return &deliveryError{retryable: false, msg: "marshal datadog payload", cause: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return &deliveryError{retryable: false, msg: "create datadog request", cause: sanitizeTransportError(err)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("DD-API-KEY", apiKey)

	resp, err := s.client.Do(req)
	if err != nil {
		return &deliveryError{retryable: true, msg: "send datadog request", cause: sanitizeTransportError(err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainResponseBytes))
		_ = resp.Body.Close()
	}()
	return classifyHTTPResponse(PlatformDatadog, resp)
}

func resolveDatadogEndpoint(cfg map[string]string, opts ValidationOptions) (string, error) {
	if apiURL := strings.TrimSpace(cfg[cfgKeyAPIURL]); apiURL != "" {
		if err := validateDestinationURL(apiURL, opts); err != nil {
			return "", err
		}
		return apiURL, nil
	}

	site := strings.TrimSpace(cfg[cfgKeySite])
	if site == "" {
		return "", fmt.Errorf("datadog api_url or site is required")
	}
	if err := validateHostname(site); err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("https://http-intake.logs.%s/api/v2/logs", site)
	if err := validateDestinationURL(endpoint, opts); err != nil {
		return "", err
	}
	return endpoint, nil
}
