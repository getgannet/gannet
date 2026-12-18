package loginfilter

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	testcontainersredis "github.com/testcontainers/testcontainers-go/modules/redis"
)

type failingScripter struct {
	err error
}

func (f failingScripter) Eval(_ context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	cmd := redis.NewCmd(context.Background())
	cmd.SetErr(f.err)
	return cmd
}

func (f failingScripter) EvalSha(_ context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	cmd := redis.NewCmd(context.Background())
	cmd.SetErr(f.err)
	return cmd
}

func (f failingScripter) EvalRO(_ context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	cmd := redis.NewCmd(context.Background())
	cmd.SetErr(f.err)
	return cmd
}

func (f failingScripter) EvalShaRO(_ context.Context, _ string, _ []string, _ ...any) *redis.Cmd {
	cmd := redis.NewCmd(context.Background())
	cmd.SetErr(f.err)
	return cmd
}

func (f failingScripter) ScriptExists(_ context.Context, _ ...string) *redis.BoolSliceCmd {
	cmd := redis.NewBoolSliceCmd(context.Background())
	cmd.SetErr(f.err)
	return cmd
}

func (f failingScripter) ScriptLoad(_ context.Context, _ string) *redis.StringCmd {
	cmd := redis.NewStringCmd(context.Background())
	cmd.SetErr(f.err)
	return cmd
}

func startTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	ctx := context.Background()
	container, err := testcontainersredis.Run(ctx, "redis:7")
	require.NoError(t, err, "start redis testcontainer")
	t.Cleanup(func() {
		_ = container.Terminate(context.Background())
	})

	connStr, err := container.ConnectionString(ctx)
	require.NoError(t, err)
	opts, err := redis.ParseURL(connStr)
	require.NoError(t, err)
	client := redis.NewClient(opts)
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.Ping(ctx).Err())
	return client
}

func testFastConfig() Config {
	return Config{
		ReconnThreshold:   120 * time.Millisecond,
		BaseBlockDuration: 200 * time.Millisecond,
		ReconnLimitForBan: 3,
		MetaChangeLimit:   2,
		MaxBanLevel:       3,
	}
}

func TestConfigValidationAndKeyTTL(t *testing.T) {
	def := DefaultConfig()
	require.NoError(t, def.Validate())

	// Default: maxBan = 10m * 32 = 320m, decay = 20m, reconn = 5m -> 345m.
	assert.Equal(t, 345*time.Minute, def.KeyTTL())

	bad := def
	bad.ReconnThreshold = 0
	assert.ErrorIs(t, bad.Validate(), ErrInvalidConfig)

	bad = def
	bad.BaseBlockDuration = -time.Second
	assert.ErrorIs(t, bad.Validate(), ErrInvalidConfig)

	bad = def
	bad.ReconnLimitForBan = 0
	assert.ErrorIs(t, bad.Validate(), ErrInvalidConfig)

	bad = def
	bad.MetaChangeLimit = 0
	assert.ErrorIs(t, bad.Validate(), ErrInvalidConfig)

	bad = def
	bad.MaxBanLevel = 0
	assert.ErrorIs(t, bad.Validate(), ErrInvalidConfig)

	// Guard against int64 shift overflow in KeyTTL().
	bad = def
	bad.BaseBlockDuration = 365 * 24 * time.Hour
	bad.MaxBanLevel = 20
	assert.ErrorIs(t, bad.Validate(), ErrInvalidConfig)

	_, err := NewSharedFilter(nil, def)
	require.Error(t, err)
}

func TestSharedFilterFailClosedAndCredentialRedaction(t *testing.T) {
	outage := errors.New("dial tcp redis://default:supersecretvalkey@valkey.internal:6379/0: connection refused")
	sf, err := NewSharedFilter(failingScripter{err: outage}, DefaultConfig())
	require.NoError(t, err)

	allowed, err := sf.CheckAndRecord(context.Background(), "peer-key-1", 12345, true)
	require.Error(t, err)
	assert.False(t, allowed, "must fail closed on Redis error")
	assert.NotContains(t, err.Error(), "supersecretvalkey", "credentials must be redacted")

	allowed, err = sf.Check(context.Background(), "peer-key-1", 12345)
	require.Error(t, err)
	assert.False(t, allowed)
	assert.NotContains(t, err.Error(), "supersecretvalkey")

	allowed, err = sf.CheckAndRecord(context.Background(), "", 12345, true)
	require.ErrorIs(t, err, ErrEmptyPeerKey)
	assert.False(t, allowed)

	stats := sf.Stats()
	assert.Equal(t, int64(2), stats.Checks)
	assert.Equal(t, int64(3), stats.Errors)
}

func TestSharedFilterLuaStateMachineAndConcurrency(t *testing.T) {
	ctx := context.Background()
	client := startTestRedis(t)
	cfg := testFastConfig()

	replicaA, err := NewSharedFilter(client, cfg)
	require.NoError(t, err)
	replicaB, err := NewSharedFilter(client, cfg)
	require.NoError(t, err)

	t.Run("same hash flapping bans across replicas and escalates exponentially", func(t *testing.T) {
		key := "peer-flap-same-hash"
		meta := uint64(0xdeadbeefcafebabe) // high bit set to verify uint64 string fidelity

		// ReconnLimitForBan is 3: calls 1..4 are admitted before the ban takes effect; call 4 triggers ban level 1.
		for i := range cfg.ReconnLimitForBan + 1 {
			filter := replicaA
			if i%2 == 1 {
				filter = replicaB
			}
			allowed, err := filter.CheckAndRecord(ctx, key, meta, true)
			require.NoError(t, err)
			assert.True(t, allowed, "attempt %d should be allowed", i+1)
		}

		// Both replicas observe the ban immediately via Check and CheckAndRecord.
		allowed, err := replicaB.Check(ctx, key, meta)
		require.NoError(t, err)
		assert.False(t, allowed, "replica B must see peer banned")

		allowed, err = replicaA.CheckAndRecord(ctx, key, meta, true)
		require.NoError(t, err)
		assert.False(t, allowed, "replica A must deny banned peer")

		// Verify TTL covers full max ban + 2*baseBlock + reconnThreshold.
		pttl, err := client.PTTL(ctx, KeyForPeer(key)).Result()
		require.NoError(t, err)
		assert.Greater(t, pttl, cfg.KeyTTL()-100*time.Millisecond, "TTL must cover full ban decay and metadata window")

		// Verify ban level 1 stored in Redis.
		levelStr, err := client.HGet(ctx, KeyForPeer(key), "ban_level").Result()
		require.NoError(t, err)
		assert.Equal(t, "1", levelStr)

		// Wait for level-1 ban (200ms) to expire, but stay inside the 2*baseBlock (400ms) decay window.
		time.Sleep(cfg.BaseBlockDuration + 40*time.Millisecond)

		allowed, err = replicaB.Check(ctx, key, meta)
		require.NoError(t, err)
		assert.True(t, allowed, "peer should be allowed after level-1 ban expires")

		// Trigger another storm immediately -> ban level escalates to 2 (400ms ban).
		for range cfg.ReconnLimitForBan + 1 {
			allowed, err = replicaA.CheckAndRecord(ctx, key, meta, true)
			require.NoError(t, err)
			assert.True(t, allowed)
		}
		allowed, err = replicaB.Check(ctx, key, meta)
		require.NoError(t, err)
		assert.False(t, allowed, "peer must be banned at level 2")

		levelStr, err = client.HGet(ctx, KeyForPeer(key), "ban_level").Result()
		require.NoError(t, err)
		assert.Equal(t, "2", levelStr, "ban level must escalate to 2 when storm resumes before decay window")

		// Ensure TTL refreshed on write and still covers full window.
		pttlAfter, err := client.PTTL(ctx, KeyForPeer(key)).Result()
		require.NoError(t, err)
		assert.Greater(t, pttlAfter, cfg.KeyTTL()-100*time.Millisecond)

		// After level-2 ban (400ms) + quiet decay (> 2*200ms = 400ms), ban level resets to 0.
		time.Sleep(2*cfg.BaseBlockDuration + 2*cfg.BaseBlockDuration + 60*time.Millisecond)
		allowed, err = replicaA.CheckAndRecord(ctx, key, meta, true)
		require.NoError(t, err)
		assert.True(t, allowed)

		levelStr, err = client.HGet(ctx, KeyForPeer(key), "ban_level").Result()
		require.NoError(t, err)
		assert.Equal(t, "0", levelStr, "ban level must reset after quiet period following ban expiry")
	})

	t.Run("metadata change limit blocks hard mode and records in advisory mode", func(t *testing.T) {
		hardKey := "peer-meta-hard"
		for i := range cfg.MetaChangeLimit {
			allowed, err := replicaA.CheckAndRecord(ctx, hardKey, uint64(i+1), true)
			require.NoError(t, err)
			assert.True(t, allowed)
		}

		// New metadata hash inside reconnThreshold must be denied on replica B.
		allowed, err := replicaB.CheckAndRecord(ctx, hardKey, uint64(cfg.MetaChangeLimit+1), true)
		require.NoError(t, err)
		assert.False(t, allowed, "meta change beyond limit must be denied")

		// Still denied on repeated attempt inside window because hard mode did not overwrite hash.
		allowed, err = replicaA.Check(ctx, hardKey, uint64(cfg.MetaChangeLimit+1))
		require.NoError(t, err)
		assert.False(t, allowed)

		// After reconnThreshold elapses, metadata change window resets.
		time.Sleep(cfg.ReconnThreshold + 30*time.Millisecond)
		allowed, err = replicaB.CheckAndRecord(ctx, hardKey, uint64(cfg.MetaChangeLimit+1), true)
		require.NoError(t, err)
		assert.True(t, allowed, "meta change must be allowed after window expires")

		// Advisory mode (blockOnDeny=false) reports denied=false AND updates state.
		advKey := "peer-meta-advisory"
		for i := range cfg.MetaChangeLimit {
			allowed, err := replicaA.CheckAndRecord(ctx, advKey, uint64(i+100), false)
			require.NoError(t, err)
			assert.True(t, allowed)
		}
		allowed, err = replicaB.CheckAndRecord(ctx, advKey, uint64(cfg.MetaChangeLimit+100), false)
		require.NoError(t, err)
		assert.False(t, allowed, "advisory mode still reports blocked decision")

		counterStr, err := client.HGet(ctx, KeyForPeer(advKey), "meta_change_counter").Result()
		require.NoError(t, err)
		assert.Equal(t, "3", counterStr, "advisory mode updates metadata counter")
	})

	t.Run("concurrent attempts across two replicas are strictly atomic", func(t *testing.T) {
		key := "peer-concurrent-race"
		meta := uint64(42)

		// Launch 20 concurrent CheckAndRecord calls split across replicaA and replicaB.
		// With ReconnLimitForBan=3, calls 1..4 are allowed (4th sets is_banned=1) and
		// calls 5..20 MUST all be denied atomically.
		const total = 20
		start := make(chan struct{})
		var allowedCount atomic.Int32
		var deniedCount atomic.Int32
		var wg sync.WaitGroup

		for i := range total {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				filter := replicaA
				if idx%2 == 1 {
					filter = replicaB
				}
				allowed, callErr := filter.CheckAndRecord(ctx, key, meta, true)
				require.NoError(t, callErr)
				if allowed {
					allowedCount.Add(1)
				} else {
					deniedCount.Add(1)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		assert.Equal(t, int32(cfg.ReconnLimitForBan+1), allowedCount.Load(), "exactly ReconnLimitForBan+1 concurrent calls should pass before ban engages")
		assert.Equal(t, int32(total-(cfg.ReconnLimitForBan+1)), deniedCount.Load(), "remaining concurrent calls must be denied atomically")
	})

	t.Run("concurrent metadata changes across two replicas enforce exact limit", func(t *testing.T) {
		key := "peer-concurrent-meta-race"
		const total = 12
		start := make(chan struct{})
		var allowedCount atomic.Int32
		var deniedCount atomic.Int32
		var wg sync.WaitGroup

		for i := range total {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				filter := replicaA
				if idx%2 == 1 {
					filter = replicaB
				}
				allowed, callErr := filter.CheckAndRecord(ctx, key, uint64(1000+idx), true)
				require.NoError(t, callErr)
				if allowed {
					allowedCount.Add(1)
				} else {
					deniedCount.Add(1)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		assert.Equal(t, int32(cfg.MetaChangeLimit), allowedCount.Load(), "exactly MetaChangeLimit distinct metadata hashes should be allowed")
		assert.Equal(t, int32(total-cfg.MetaChangeLimit), deniedCount.Load(), "excess concurrent metadata changes must be denied atomically")
	})
}
