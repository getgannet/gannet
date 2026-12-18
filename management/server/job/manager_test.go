package job

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func TestCloseChannel_OwnSession(t *testing.T) {
	ctx := context.Background()
	mockStore := store.NewMockStore(gomock.NewController(t))
	jm := NewJobManager(nil, mockStore, nil)

	session := NewChannel()
	jm.jobChannels["peer-1"] = session
	jm.pending["job-1"] = &Event{PeerID: "peer-1"}
	jm.pending["job-2"] = &Event{PeerID: "peer-2"}

	mockStore.EXPECT().MarkPendingJobsAsFailed(gomock.Any(), "account-1", "peer-1", "job-1", gomock.Any()).Return(nil)

	jm.CloseChannel(ctx, "account-1", "peer-1", session)

	assert.False(t, jm.IsPeerConnected("peer-1"))
	_, err := session.Event(ctx)
	assert.ErrorIs(t, err, ErrJobChannelClosed)
	assert.NotContains(t, jm.pending, "job-1")
	assert.Contains(t, jm.pending, "job-2", "jobs of other peers must be kept")
}

func TestCloseChannel_NewerSessionOwnsPeer(t *testing.T) {
	ctx := context.Background()
	jm := NewJobManager(nil, store.NewMockStore(gomock.NewController(t)), nil)

	stale := NewChannel()
	current := NewChannel()
	jm.jobChannels["peer-1"] = current
	jm.pending["job-1"] = &Event{PeerID: "peer-1"}

	jm.CloseChannel(ctx, "account-1", "peer-1", stale)

	require.True(t, jm.IsPeerConnected("peer-1"))
	assert.Contains(t, jm.pending, "job-1", "jobs served by the newer stream must not be failed")

	event := &Event{PeerID: "peer-1"}
	require.NoError(t, current.AddEvent(ctx, time.Second, event))
	got, err := current.Event(ctx)
	require.NoError(t, err, "newer session channel must stay open")
	assert.Equal(t, event, got)
}

func TestCreateJobChannel_ReplacesSessionAndDropsItsPendingJobs(t *testing.T) {
	ctx := context.Background()
	mockStore := store.NewMockStore(gomock.NewController(t))
	jm := NewJobManager(nil, mockStore, nil)

	stale := NewChannel()
	jm.jobChannels["peer-1"] = stale
	jm.pending["job-1"] = &Event{PeerID: "peer-1"}
	jm.pending["job-2"] = &Event{PeerID: "peer-2"}

	mockStore.EXPECT().MarkAllPendingJobsAsFailed(gomock.Any(), "account-1", "peer-1", gomock.Any()).Return(nil)
	mockStore.EXPECT().MarkPendingJobsAsFailed(gomock.Any(), "account-1", "peer-1", "job-1", "Pending job cleanup: job stream replaced by a newer stream").Return(nil)

	current := jm.CreateJobChannel(ctx, "account-1", "peer-1")

	require.NotSame(t, stale, current)
	_, err := stale.Event(ctx)
	assert.ErrorIs(t, err, ErrJobChannelClosed, "replaced channel must be closed")
	assert.True(t, jm.IsPeerConnected("peer-1"))
	assert.False(t, jm.IsPeerHasPendingJobs("peer-1"), "jobs of the replaced stream must be dropped")
	assert.Contains(t, jm.pending, "job-2", "jobs of other peers must be kept")
}

func TestDeliverLocalJob_PrunesStalePendingEntriesAndErrorsWithoutChannel(t *testing.T) {
	ctx := context.Background()
	jm := NewJobManager(nil, nil, nil)

	// Missing channel returns ErrNoLocalJobChannel.
	err := jm.DeliverLocalJob(ctx, "account-1", "peer-missing", &proto.JobRequest{ID: []byte("job-x")}, time.Second)
	require.ErrorIs(t, err, ErrNoLocalJobChannel)

	ch := NewChannel()
	jm.jobChannels["peer-1"] = ch
	jm.pending["job-expired"] = &Event{PeerID: "peer-1"}
	jm.pending["job-other-peer"] = &Event{PeerID: "peer-2"}

	require.NoError(t, jm.DeliverLocalJob(ctx, "account-1", "peer-1", &proto.JobRequest{ID: []byte("job-new")}, time.Second))

	assert.NotContains(t, jm.pending, "job-expired", "stale pending entry for same peer must be pruned")
	assert.Contains(t, jm.pending, "job-new")
	assert.Contains(t, jm.pending, "job-other-peer", "other peers' pending entries must not be pruned")
}
