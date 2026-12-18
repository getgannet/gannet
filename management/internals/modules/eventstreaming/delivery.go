package eventstreaming

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

const (
	defaultHTTPTimeout    = 10 * time.Second
	maxDrainResponseBytes = 4096
	maxRenderedBodyBytes  = 1 << 20 // 1 MiB
)

// Sender delivers a single audit StreamEvent to an external platform.
type Sender interface {
	Send(ctx context.Context, integration *Integration, event StreamEvent) error
}

type deliveryError struct {
	statusCode int
	retryable  bool
	msg        string
	cause      error
}

func (e *deliveryError) Error() string {
	if e.statusCode > 0 {
		return fmt.Sprintf("%s (status %d)", e.msg, e.statusCode)
	}
	if e.cause != nil {
		return fmt.Sprintf("%s: %v", e.msg, e.cause)
	}
	return e.msg
}

func (e *deliveryError) Unwrap() error {
	return e.cause
}

func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var dErr *deliveryError
	if errors.As(err, &dErr) {
		return dErr.retryable
	}
	// Unknown transport errors are treated as transient.
	return true
}

func isRetryableHTTPStatus(statusCode int) bool {
	return statusCode == http.StatusRequestTimeout ||
		statusCode == http.StatusTooManyRequests ||
		statusCode >= http.StatusInternalServerError
}

func classifyHTTPResponse(platform Platform, resp *http.Response) error {
	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		return nil
	}

	return &deliveryError{
		statusCode: resp.StatusCode,
		retryable:  isRetryableHTTPStatus(resp.StatusCode),
		msg:        fmt.Sprintf("%s endpoint rejected event", platform),
	}
}

func sanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("%s request failed: %w", urlErr.Op, sanitizeTransportError(urlErr.Err))
	}
	return err
}

func newDefaultHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type routerSender struct {
	generic  Sender
	datadog  Sender
	s3       Sender
	firehose Sender
}

func newRouterSender(httpClient *http.Client, opts ValidationOptions) Sender {
	return &routerSender{
		generic:  newGenericHTTPSender(httpClient, opts),
		datadog:  newDatadogSender(httpClient, opts),
		s3:       newS3Sender(httpClient, opts),
		firehose: newFirehoseSender(httpClient, opts),
	}
}

func (s *routerSender) Send(ctx context.Context, integration *Integration, event StreamEvent) error {
	switch integration.Platform {
	case PlatformGenericHTTP:
		return s.generic.Send(ctx, integration, event)
	case PlatformDatadog:
		return s.datadog.Send(ctx, integration, event)
	case PlatformS3:
		return s.s3.Send(ctx, integration, event)
	case PlatformFirehose:
		return s.firehose.Send(ctx, integration, event)
	default:
		return &deliveryError{
			retryable: false,
			msg:       fmt.Sprintf("unsupported platform %q", integration.Platform),
		}
	}
}
