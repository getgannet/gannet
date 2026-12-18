package eventstreaming

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type genericHTTPSender struct {
	client *http.Client
	opts   ValidationOptions
}

func newGenericHTTPSender(client *http.Client, opts ValidationOptions) *genericHTTPSender {
	return &genericHTTPSender{
		client: client,
		opts:   opts,
	}
}

func (s *genericHTTPSender) Send(ctx context.Context, integration *Integration, event StreamEvent) error {
	targetURL := strings.TrimSpace(integration.Config[cfgKeyURL])
	if err := validateDestinationURL(targetURL, s.opts); err != nil {
		return &deliveryError{retryable: false, msg: "invalid generic_http URL", cause: err}
	}

	payload, err := renderGenericHTTPBody(integration.Config[cfgKeyBodyTemplate], event)
	if err != nil {
		return &deliveryError{retryable: false, msg: "render generic_http payload", cause: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return &deliveryError{retryable: false, msg: "create generic_http request", cause: sanitizeTransportError(err)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "gannet-event-streaming/1.0")

	if rawHeaders := strings.TrimSpace(integration.Config[cfgKeyHeaders]); rawHeaders != "" {
		headers, err := parseAndValidateHeaders(rawHeaders)
		if err != nil {
			return &deliveryError{retryable: false, msg: "parse generic_http headers", cause: err}
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return &deliveryError{retryable: true, msg: "send generic_http request", cause: sanitizeTransportError(err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainResponseBytes))
		_ = resp.Body.Close()
	}()
	return classifyHTTPResponse(PlatformGenericHTTP, resp)
}

func renderGenericHTTPBody(bodyTemplate string, event StreamEvent) ([]byte, error) {
	if strings.TrimSpace(bodyTemplate) == "" {
		payload, err := json.Marshal(event)
		if err != nil {
			return nil, fmt.Errorf("marshal event: %w", err)
		}
		return payload, nil
	}

	tpl, err := parseBodyTemplate(bodyTemplate)
	if err != nil {
		return nil, fmt.Errorf("parse body template: %w", err)
	}

	buf := &limitedBuffer{limit: maxRenderedBodyBytes}
	if err := tpl.Execute(buf, event); err != nil {
		return nil, fmt.Errorf("execute body template: %w", err)
	}
	return buf.buf.Bytes(), nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.limit {
		return 0, errors.New("rendered body exceeds maximum allowed size")
	}
	return l.buf.Write(p)
}
