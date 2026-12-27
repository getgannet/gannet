package eventstreaming

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/google/uuid"
)

type s3Sender struct {
	client *http.Client
	opts   ValidationOptions
}

func newS3Sender(client *http.Client, opts ValidationOptions) *s3Sender {
	return &s3Sender{
		client: client,
		opts:   opts,
	}
}

func (s *s3Sender) Send(ctx context.Context, integration *Integration, event StreamEvent) error {
	cfg := integration.Config
	bucket := strings.TrimSpace(cfg[cfgKeyBucketName])
	region := strings.TrimSpace(cfg[cfgKeyRegion])
	accessKey := firstNonEmpty(cfg[cfgKeyAccessKey], cfg[cfgKeyAccessKeyID])
	secretKey := firstNonEmpty(cfg[cfgKeySecretKey], cfg[cfgKeySecretAccessKey])
	sessionToken := strings.TrimSpace(cfg[cfgKeySessionToken])
	endpoint := strings.TrimSpace(cfg[cfgKeyEndpoint])
	prefix := strings.Trim(strings.TrimSpace(cfg[cfgKeyPrefix]), "/")

	if bucket == "" || !awsRegionRe.MatchString(region) || accessKey == "" || secretKey == "" {
		return &deliveryError{retryable: false, msg: "incomplete s3 configuration"}
	}
	if accessKey == MaskedValue || secretKey == MaskedValue || sessionToken == MaskedValue {
		return &deliveryError{retryable: false, msg: "s3 credentials must not be masked placeholders"}
	}
	if endpoint != "" {
		if err := validateDestinationURL(endpoint, s.opts); err != nil {
			return &deliveryError{retryable: false, msg: "invalid s3 endpoint", cause: err}
		}
	}

	payload, err := json.Marshal(event)
	if err != nil {
		return &deliveryError{retryable: false, msg: "marshal s3 payload", cause: err}
	}
	payload = append(payload, '\n')

	s3Opts := s3.Options{
		Region:           region,
		Credentials:      credentials.NewStaticCredentialsProvider(accessKey, secretKey, sessionToken),
		HTTPClient:       s.client,
		RetryMaxAttempts: 1,
	}
	if endpoint != "" {
		s3Opts.BaseEndpoint = aws.String(endpoint)
		s3Opts.UsePathStyle = true
		s3Opts.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	}

	client := s3.New(s3Opts)
	objectKey := buildS3ObjectKey(prefix, event)

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(objectKey),
		Body:        bytes.NewReader(payload),
		ContentType: aws.String("application/json"),
	})
	if err == nil {
		return nil
	}

	var respErr *smithyhttp.ResponseError
	if errors.As(err, &respErr) {
		code := respErr.HTTPStatusCode()
		return &deliveryError{
			statusCode: code,
			retryable:  isRetryableHTTPStatus(code),
			msg:        "s3 PutObject failed",
			cause:      err,
		}
	}

	return &deliveryError{
		retryable: true,
		msg:       "s3 PutObject transport error",
		cause:     sanitizeTransportError(err),
	}
}

func buildS3ObjectKey(prefix string, event StreamEvent) string {
	ts := event.Timestamp.UTC()
	safeAccount := sanitizeKeySegment(event.AccountID)
	safeEventID := sanitizeKeySegment(event.CanonicalEventID())
	name := fmt.Sprintf("%s-%s-%s-%s.json",
		ts.Format("20060102T150405.000Z"),
		safeAccount,
		safeEventID,
		uuid.NewString(),
	)
	datePath := fmt.Sprintf("%04d/%02d/%02d/%s", ts.Year(), ts.Month(), ts.Day(), name)
	if prefix == "" {
		return datePath
	}
	return prefix + "/" + datePath
}

func sanitizeKeySegment(s string) string {
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
