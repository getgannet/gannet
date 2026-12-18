package eventstreaming

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/shared/db/dbtest"
	"github.com/netbirdio/netbird/management/server/activity"
)

func sampleActivityEvent(accountID string, id uint64) *activity.Event {
	return &activity.Event{
		ID:             id,
		Timestamp:      time.Date(2026, 6, 15, 10, 30, 0, 0, time.UTC),
		Activity:       activity.PeerAddedByUser,
		AccountID:      accountID,
		InitiatorID:    "user-1",
		InitiatorName:  "Alice",
		InitiatorEmail: "alice@example.com",
		TargetID:       "peer-42",
		Meta:           map[string]any{"name": "laptop-1", "ip": "100.64.0.2"},
	}
}

func TestSenders_AllPlatforms(t *testing.T) {
	ctx := context.Background()
	event := NewStreamEvent(sampleActivityEvent("acc-1", 77))
	opts := ValidationOptions{AllowInsecureHTTP: true}

	t.Run("generic_http default JSON and custom headers", func(t *testing.T) {
		var gotAuth, gotCustom, gotCT string
		var gotBody []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotCustom = r.Header.Get("X-Env")
			gotCT = r.Header.Get("Content-Type")
			gotBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		sender := newRouterSender(srv.Client(), opts)
		err := sender.Send(ctx, &Integration{
			Platform: PlatformGenericHTTP,
			Config: map[string]string{
				"url":     srv.URL + "/webhook",
				"headers": `{"Authorization":"Bearer my-secret","X-Env":"prod"}`,
			},
		}, event)
		require.NoError(t, err)
		assert.Equal(t, "Bearer my-secret", gotAuth)
		assert.Equal(t, "prod", gotCustom)
		assert.Equal(t, "application/json", gotCT)

		var decoded StreamEvent
		require.NoError(t, json.Unmarshal(gotBody, &decoded))
		assert.Equal(t, uint64(77), decoded.ID)
		assert.Equal(t, "acc-1", decoded.AccountID)
		assert.Equal(t, "user-1", decoded.InitiatorID)
		assert.Equal(t, "peer-42", decoded.TargetID)
		assert.Equal(t, activity.PeerAddedByUser.StringCode(), decoded.ActivityCode)
	})

	t.Run("generic_http custom body_template", func(t *testing.T) {
		var gotBody string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		tpl := `{"id":"{{.ID}}","ts":"{{.Timestamp.Format "2006-01-02T15:04:05Z07:00"}}","msg":"{{.Message}}","initiator":"{{.InitiatorID}}","target":"{{.TargetID}}"}`
		sender := newRouterSender(srv.Client(), opts)
		err := sender.Send(ctx, &Integration{
			Platform: PlatformGenericHTTP,
			Config: map[string]string{
				"url":           srv.URL,
				"body_template": tpl,
			},
		}, event)
		require.NoError(t, err)

		var parsed map[string]string
		require.NoError(t, json.Unmarshal([]byte(gotBody), &parsed))
		assert.Equal(t, "77", parsed["id"])
		assert.Equal(t, "2026-06-15T10:30:00Z", parsed["ts"])
		assert.Equal(t, activity.PeerAddedByUser.Message(), parsed["msg"])
		assert.Equal(t, "user-1", parsed["initiator"])
		assert.Equal(t, "peer-42", parsed["target"])
	})

	t.Run("datadog logs intake v2", func(t *testing.T) {
		var gotAPIKey string
		var gotEntries []datadogLogEntry
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAPIKey = r.Header.Get("DD-API-KEY")
			require.NoError(t, json.NewDecoder(r.Body).Decode(&gotEntries))
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		sender := newRouterSender(srv.Client(), opts)
		err := sender.Send(ctx, &Integration{
			Platform: PlatformDatadog,
			Config: map[string]string{
				"api_key": "dd-secret-token",
				"api_url": srv.URL + "/api/v2/logs",
			},
		}, event)
		require.NoError(t, err)
		assert.Equal(t, "dd-secret-token", gotAPIKey)
		require.Len(t, gotEntries, 1)
		assert.Equal(t, datadogSource, gotEntries[0].DDSource)
		assert.Equal(t, datadogService, gotEntries[0].Service)
		assert.Equal(t, event.Message, gotEntries[0].Message)
		assert.Equal(t, event.ID, gotEntries[0].Event.ID)
	})

	t.Run("s3 PutObject with SigV4", func(t *testing.T) {
		var gotMethod, gotPath, gotAuth, gotCT string
		var gotBody []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotPath = r.URL.Path
			gotAuth = r.Header.Get("Authorization")
			gotCT = r.Header.Get("Content-Type")
			gotBody, _ = io.ReadAll(r.Body)
			w.Header().Set("ETag", `"mock-etag"`)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		sender := newRouterSender(srv.Client(), opts)
		err := sender.Send(ctx, &Integration{
			Platform: PlatformS3,
			Config: map[string]string{
				"bucket_name": "audit-logs",
				"region":      "eu-central-1",
				"access_key":  "AKIAIOSFODNN7EXAMPLE",
				"secret_key":  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				"endpoint":    srv.URL,
				"prefix":      "gannet/audit",
			},
		}, event)
		require.NoError(t, err)
		assert.Equal(t, http.MethodPut, gotMethod)
		assert.True(t, strings.HasPrefix(gotPath, "/audit-logs/gannet/audit/2026/06/15/"), "unexpected S3 path: %s", gotPath)
		assert.True(t, strings.HasSuffix(gotPath, ".json"), "unexpected S3 path: %s", gotPath)
		assert.Contains(t, gotAuth, "AWS4-HMAC-SHA256")
		assert.Contains(t, gotAuth, "/eu-central-1/s3/aws4_request")
		assert.Equal(t, "application/json", gotCT)

		var decoded StreamEvent
		require.NoError(t, json.Unmarshal(gotBody, &decoded))
		assert.Equal(t, uint64(77), decoded.ID)
	})

	t.Run("firehose PutRecord with SigV4", func(t *testing.T) {
		var gotTarget, gotCT, gotAuth string
		var gotReq firehosePutRecordRequest
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotTarget = r.Header.Get("X-Amz-Target")
			gotCT = r.Header.Get("Content-Type")
			gotAuth = r.Header.Get("Authorization")
			require.NoError(t, json.NewDecoder(r.Body).Decode(&gotReq))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"RecordId":"rec-1"}`))
		}))
		defer srv.Close()

		sender := newRouterSender(srv.Client(), opts)
		err := sender.Send(ctx, &Integration{
			Platform: PlatformFirehose,
			Config: map[string]string{
				"stream_name": "gannet-audit-stream",
				"region":      "us-east-1",
				"access_key":  "AKIAIOSFODNN7EXAMPLE",
				"secret_key":  "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
				"endpoint":    srv.URL,
			},
		}, event)
		require.NoError(t, err)
		assert.Equal(t, firehosePutRecordOp, gotTarget)
		assert.Equal(t, firehoseContentType, gotCT)
		assert.Contains(t, gotAuth, "AWS4-HMAC-SHA256")
		assert.Contains(t, gotAuth, "/us-east-1/firehose/aws4_request")
		assert.Equal(t, "gannet-audit-stream", gotReq.DeliveryStreamName)

		var decoded StreamEvent
		require.NoError(t, json.Unmarshal(gotReq.Record.Data, &decoded))
		assert.Equal(t, uint64(77), decoded.ID)
		assert.Equal(t, "acc-1", decoded.AccountID)
	})
}

func TestDispatcher_FanOutViaHookedStore(t *testing.T) {
	conn := dbtest.NewConn(t, &Integration{})
	repo := NewRepository(conn, newTestFieldEncrypt(t))
	ctx := context.Background()

	var mu sync.Mutex
	var receivedA, receivedB []StreamEvent
	done := make(chan struct{}, 2)

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev StreamEvent
		if json.NewDecoder(r.Body).Decode(&ev) == nil {
			mu.Lock()
			receivedA = append(receivedA, ev)
			mu.Unlock()
			done <- struct{}{}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srvA.Close()

	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var entries []datadogLogEntry
		if json.NewDecoder(r.Body).Decode(&entries) == nil && len(entries) == 1 {
			mu.Lock()
			receivedB = append(receivedB, entries[0].Event)
			mu.Unlock()
			done <- struct{}{}
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srvB.Close()

	_, err := repo.Create(ctx, &Integration{
		AccountID: "acc-1",
		Platform:  PlatformGenericHTTP,
		Enabled:   true,
		Config:    map[string]string{"url": srvA.URL},
	})
	require.NoError(t, err)
	_, err = repo.Create(ctx, &Integration{
		AccountID: "acc-1",
		Platform:  PlatformDatadog,
		Enabled:   true,
		Config:    map[string]string{"api_key": "key-1", "api_url": srvB.URL},
	})
	require.NoError(t, err)
	// Disabled integration must not receive events.
	_, err = repo.Create(ctx, &Integration{
		AccountID: "acc-1",
		Platform:  PlatformGenericHTTP,
		Enabled:   false,
		Config:    map[string]string{"url": srvA.URL},
	})
	require.NoError(t, err)

	dispatcher := NewDispatcher(repo, DispatcherOptions{
		QueueSize:         32,
		Workers:           2,
		MaxAttempts:       2,
		InitialBackoff:    5 * time.Millisecond,
		ValidationOptions: ValidationOptions{AllowInsecureHTTP: true},
	})
	defer dispatcher.Stop()

	hookedStore := NewHookedStore(&activity.InMemoryEventStore{}, dispatcher)
	saved, err := hookedStore.Save(ctx, sampleActivityEvent("acc-1", 0))
	require.NoError(t, err)

	for range 2 {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for async event delivery")
		}
	}

	mu.Lock()
	assert.Len(t, receivedA, 1)
	assert.Len(t, receivedB, 1)
	if len(receivedA) == 1 {
		assert.Equal(t, saved.ID, receivedA[0].ID)
	}
	if len(receivedB) == 1 {
		assert.Equal(t, saved.ID, receivedB[0].ID)
	}
	mu.Unlock()
	assert.Eventually(t, func() bool { return dispatcher.DeliveredCount() == 2 }, time.Second, 5*time.Millisecond)
}

func TestDispatcher_RetriesTransientErrorsAndSkipsPermanent4xx(t *testing.T) {
	conn := dbtest.NewConn(t, &Integration{})
	repo := NewRepository(conn, newTestFieldEncrypt(t))
	ctx := context.Background()

	t.Run("retries 503 with backoff until success", func(t *testing.T) {
		var attempts atomic.Int32
		succeeded := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			succeeded <- struct{}{}
		}))
		defer srv.Close()

		_, err := repo.Create(ctx, &Integration{
			AccountID: "acc-retry",
			Platform:  PlatformGenericHTTP,
			Enabled:   true,
			Config:    map[string]string{"url": srv.URL},
		})
		require.NoError(t, err)

		d := NewDispatcher(repo, DispatcherOptions{
			QueueSize:         8,
			Workers:           1,
			MaxAttempts:       4,
			InitialBackoff:    10 * time.Millisecond,
			MaxBackoff:        40 * time.Millisecond,
			ValidationOptions: ValidationOptions{AllowInsecureHTTP: true},
		})
		defer d.Stop()

		require.True(t, d.Enqueue(sampleActivityEvent("acc-retry", 1)))
		select {
		case <-succeeded:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for retried delivery")
		}
		assert.Equal(t, int32(3), attempts.Load())
		assert.Eventually(t, func() bool { return d.DeliveredCount() == 1 }, time.Second, 5*time.Millisecond)
		assert.Equal(t, int64(0), d.FailedCount())
	})

	t.Run("does not retry permanent 400 error", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer srv.Close()

		_, err := repo.Create(ctx, &Integration{
			AccountID: "acc-400",
			Platform:  PlatformGenericHTTP,
			Enabled:   true,
			Config:    map[string]string{"url": srv.URL},
		})
		require.NoError(t, err)

		d := NewDispatcher(repo, DispatcherOptions{
			QueueSize:         8,
			Workers:           1,
			MaxAttempts:       4,
			InitialBackoff:    10 * time.Millisecond,
			ValidationOptions: ValidationOptions{AllowInsecureHTTP: true},
		})
		defer d.Stop()

		require.True(t, d.Enqueue(sampleActivityEvent("acc-400", 2)))
		assert.Eventually(t, func() bool { return d.FailedCount() == 1 }, 2*time.Second, 5*time.Millisecond)
		assert.Equal(t, int32(1), attempts.Load(), "400 errors should not be retried")
	})
}

func TestDispatcher_QueueSaturationAndCleanShutdown(t *testing.T) {
	conn := dbtest.NewConn(t, &Integration{})
	repo := NewRepository(conn, newTestFieldEncrypt(t))
	ctx := context.Background()

	block := make(chan struct{})
	inFlight := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case inFlight <- struct{}{}:
		default:
		}
		select {
		case <-block:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(block)
		srv.Close()
	}()

	_, err := repo.Create(ctx, &Integration{
		AccountID: "acc-sat",
		Platform:  PlatformGenericHTTP,
		Enabled:   true,
		Config:    map[string]string{"url": srv.URL},
	})
	require.NoError(t, err)

	d := NewDispatcher(repo, DispatcherOptions{
		QueueSize:         2,
		Workers:           1,
		MaxAttempts:       2,
		InitialBackoff:    5 * time.Millisecond,
		ValidationOptions: ValidationOptions{AllowInsecureHTTP: true},
	})

	// First event occupies the single worker.
	require.True(t, d.Enqueue(sampleActivityEvent("acc-sat", 1)))
	select {
	case <-inFlight:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start first delivery")
	}

	// Enqueue burst larger than QueueSize: must never block and must count drops.
	for i := uint64(2); i <= 12; i++ {
		d.Enqueue(sampleActivityEvent("acc-sat", i))
	}
	assert.Positive(t, d.DroppedCount(), "overflow events must be dropped and counted")

	// Stop cancels the blocked in-flight request promptly and is idempotent.
	stopDone := make(chan struct{})
	go func() {
		d.Stop()
		d.Stop() // idempotent second call
		close(stopDone)
	}()
	select {
	case <-stopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop() hung while cancelling in-flight delivery")
	}

	assert.False(t, d.Enqueue(sampleActivityEvent("acc-sat", 99)), "Enqueue after Stop must return false")
}
