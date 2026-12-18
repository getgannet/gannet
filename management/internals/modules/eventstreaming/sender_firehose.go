package eventstreaming

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

const (
	firehoseServiceName = "firehose"
	firehosePutRecordOp = "Firehose_20150804.PutRecord"
	firehoseContentType = "application/x-amz-json-1.1"
)

type firehosePutRecordRequest struct {
	DeliveryStreamName string         `json:"DeliveryStreamName"`
	Record             firehoseRecord `json:"Record"`
}

type firehoseRecord struct {
	Data []byte `json:"Data"`
}

type firehoseSender struct {
	client *http.Client
	signer *v4.Signer
	opts   ValidationOptions
}

func newFirehoseSender(client *http.Client, opts ValidationOptions) *firehoseSender {
	return &firehoseSender{
		client: client,
		signer: v4.NewSigner(),
		opts:   opts,
	}
}

func (s *firehoseSender) Send(ctx context.Context, integration *Integration, event StreamEvent) error {
	cfg := integration.Config
	streamName := firstNonEmpty(cfg[cfgKeyStreamName], cfg[cfgKeyDeliveryStreamName])
	region := strings.TrimSpace(cfg[cfgKeyRegion])
	accessKey := firstNonEmpty(cfg[cfgKeyAccessKey], cfg[cfgKeyAccessKeyID])
	secretKey := firstNonEmpty(cfg[cfgKeySecretKey], cfg[cfgKeySecretAccessKey])
	sessionToken := strings.TrimSpace(cfg[cfgKeySessionToken])

	if streamName == "" || !awsRegionRe.MatchString(region) || accessKey == "" || secretKey == "" {
		return &deliveryError{retryable: false, msg: "incomplete firehose configuration"}
	}
	if accessKey == MaskedValue || secretKey == MaskedValue || sessionToken == MaskedValue {
		return &deliveryError{retryable: false, msg: "firehose credentials must not be masked placeholders"}
	}

	endpoint := strings.TrimSpace(cfg[cfgKeyEndpoint])
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://firehose.%s.amazonaws.com/", region)
	}
	if err := validateDestinationURL(endpoint, s.opts); err != nil {
		return &deliveryError{retryable: false, msg: "invalid firehose endpoint", cause: err}
	}

	eventBytes, err := json.Marshal(event)
	if err != nil {
		return &deliveryError{retryable: false, msg: "marshal firehose event", cause: err}
	}
	eventBytes = append(eventBytes, '\n')

	bodyBytes, err := json.Marshal(firehosePutRecordRequest{
		DeliveryStreamName: streamName,
		Record:             firehoseRecord{Data: eventBytes},
	})
	if err != nil {
		return &deliveryError{retryable: false, msg: "marshal firehose PutRecord request", cause: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return &deliveryError{retryable: false, msg: "create firehose request", cause: sanitizeTransportError(err)}
	}
	req.Header.Set("Content-Type", firehoseContentType)
	req.Header.Set("X-Amz-Target", firehosePutRecordOp)

	sum := sha256.Sum256(bodyBytes)
	payloadHash := hex.EncodeToString(sum[:])

	creds := aws.Credentials{
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		SessionToken:    sessionToken,
	}
	if err := s.signer.SignHTTP(ctx, creds, req, payloadHash, firehoseServiceName, region, time.Now().UTC()); err != nil {
		return &deliveryError{retryable: false, msg: "sign firehose request", cause: err}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return &deliveryError{retryable: true, msg: "send firehose request", cause: sanitizeTransportError(err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainResponseBytes))
		_ = resp.Body.Close()
	}()
	return classifyHTTPResponse(PlatformFirehose, resp)
}
