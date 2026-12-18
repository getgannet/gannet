package manager

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/netbirdio/netbird/management/internals/modules/notifications"
)

// Sender delivers a notification payload to a single notification channel.
type Sender interface {
	Send(ctx context.Context, channel *notifications.Channel, payload *notifications.NotificationPayload) error
}

// DeliveryError wraps a transport failure with retryability classification.
type DeliveryError struct {
	Retryable bool
	Err       error
}

func (e *DeliveryError) Error() string {
	return e.Err.Error()
}

func (e *DeliveryError) Unwrap() error {
	return e.Err
}

func newRetryableError(err error) error {
	return &DeliveryError{Retryable: true, Err: err}
}

func newPermanentError(err error) error {
	return &DeliveryError{Retryable: false, Err: err}
}

func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var deliveryErr *DeliveryError
	if errors.As(err, &deliveryErr) {
		return deliveryErr.Retryable
	}
	return true
}

// Dispatcher routes notification payloads to the transport matching each channel type.
type Dispatcher struct {
	email   Sender
	webhook Sender
	slack   Sender
}

// sanitizeTransportError strips *url.Error wrappers so secret webhook or Slack
// URLs, query parameters, and tokens are never emitted in logs or API responses.
func sanitizeTransportError(contextMsg string, err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	return fmt.Errorf("%s: %w", contextMsg, err)
}

// NewDispatcher constructs a Dispatcher with concrete transports for email, webhook, and Slack.
func NewDispatcher(cfg Config) *Dispatcher {
	cfg = cfg.withDefaults()
	return &Dispatcher{
		email:   NewEmailSender(cfg.SMTP, nil),
		webhook: NewWebhookSender(cfg.HTTPTimeout, cfg.AllowHTTPWebhooks, cfg.AllowPrivateWebhooks, nil),
		slack:   NewSlackSender(cfg.HTTPTimeout, notifications.ValidationOptions{AllowInsecureHTTP: cfg.AllowHTTPWebhooks, AllowCustomSlackHost: cfg.AllowCustomSlackHost}, nil),
	}
}

// Send dispatches payload to channel using the transport matching channel.Type.
func (d *Dispatcher) Send(ctx context.Context, channel *notifications.Channel, payload *notifications.NotificationPayload) error {
	if channel == nil || payload == nil {
		return newPermanentError(errors.New("channel and payload are required"))
	}

	switch channel.Type {
	case notifications.ChannelTypeEmail:
		if d.email == nil {
			return newPermanentError(errors.New("email transport is not configured"))
		}
		return d.email.Send(ctx, channel, payload)
	case notifications.ChannelTypeWebhook:
		if d.webhook == nil {
			return newPermanentError(errors.New("webhook transport is not configured"))
		}
		return d.webhook.Send(ctx, channel, payload)
	case notifications.ChannelTypeSlack:
		if d.slack == nil {
			return newPermanentError(errors.New("slack transport is not configured"))
		}
		return d.slack.Send(ctx, channel, payload)
	default:
		return newPermanentError(fmt.Errorf("unsupported channel type %q", channel.Type))
	}
}
