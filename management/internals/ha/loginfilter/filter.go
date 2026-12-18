package loginfilter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/netbirdio/netbird/shared/ha/redact"
)

const (
	// DefaultReconnThreshold matches the standalone login filter reconnection window.
	DefaultReconnThreshold = 5 * time.Minute
	// DefaultBaseBlockDuration matches the standalone login filter base ban duration.
	DefaultBaseBlockDuration = 10 * time.Minute
	// DefaultReconnLimitForBan matches the standalone login filter reconnection limit.
	DefaultReconnLimitForBan = 30
	// DefaultMetaChangeLimit matches the standalone login filter metadata change limit.
	DefaultMetaChangeLimit = 5
	// DefaultMaxBanLevel matches the standalone login filter maximum ban level.
	DefaultMaxBanLevel = 6

	keyPrefix = "gannet:ha:loginfilter:v1:"

	modeCheckOnly         = 0
	modeCheckAndRecord    = 1
	modeAdvisoryAndRecord = 2
)

// ErrInvalidConfig is returned when the shared login filter configuration is invalid.
var ErrInvalidConfig = errors.New("invalid shared login filter configuration")

// ErrEmptyPeerKey is returned when a login filter operation receives an empty peer key.
var ErrEmptyPeerKey = errors.New("peer public key must not be empty")

// Config configures the shared login filter thresholds and ban progression.
type Config struct {
	ReconnThreshold   time.Duration
	BaseBlockDuration time.Duration
	ReconnLimitForBan int
	MetaChangeLimit   int
	MaxBanLevel       int
}

// DefaultConfig returns the standard login filter configuration matching standalone mode.
func DefaultConfig() Config {
	return Config{
		ReconnThreshold:   DefaultReconnThreshold,
		BaseBlockDuration: DefaultBaseBlockDuration,
		ReconnLimitForBan: DefaultReconnLimitForBan,
		MetaChangeLimit:   DefaultMetaChangeLimit,
		MaxBanLevel:       DefaultMaxBanLevel,
	}
}

// Validate checks that all thresholds and limits are strictly positive.
func (c Config) Validate() error {
	if c.ReconnThreshold <= 0 {
		return fmt.Errorf("%w: reconnThreshold must be positive", ErrInvalidConfig)
	}
	if c.BaseBlockDuration <= 0 {
		return fmt.Errorf("%w: baseBlockDuration must be positive", ErrInvalidConfig)
	}
	if c.ReconnLimitForBan <= 0 {
		return fmt.Errorf("%w: reconnLimitForBan must be positive", ErrInvalidConfig)
	}
	if c.MetaChangeLimit <= 0 {
		return fmt.Errorf("%w: metaChangeLimit must be positive", ErrInvalidConfig)
	}
	if c.MaxBanLevel <= 0 || c.MaxBanLevel > 30 {
		return fmt.Errorf("%w: maxBanLevel must be between 1 and 30", ErrInvalidConfig)
	}
	shift := uint(c.MaxBanLevel - 1)
	if c.BaseBlockDuration > time.Duration(math.MaxInt64>>shift) {
		return fmt.Errorf("%w: max ban duration overflows time.Duration", ErrInvalidConfig)
	}
	maxBan := c.BaseBlockDuration << shift
	if c.BaseBlockDuration > time.Duration(math.MaxInt64/2) {
		return fmt.Errorf("%w: decay window overflows time.Duration", ErrInvalidConfig)
	}
	decayWindow := 2 * c.BaseBlockDuration
	if maxBan > time.Duration(math.MaxInt64)-decayWindow ||
		maxBan+decayWindow > time.Duration(math.MaxInt64)-c.ReconnThreshold {
		return fmt.Errorf("%w: computed key TTL overflows time.Duration", ErrInvalidConfig)
	}
	return nil
}

// KeyTTL computes the minimum key TTL covering the maximum ban duration,
// the quiet-period ban-level decay window (2 * BaseBlockDuration), and
// the metadata-change/reconnection window so premature key expiry never
// resets ban progression.
func (c Config) KeyTTL() time.Duration {
	maxBan := c.BaseBlockDuration << (c.MaxBanLevel - 1)
	decayWindow := 2 * c.BaseBlockDuration
	return maxBan + decayWindow + c.ReconnThreshold
}

// Stats holds atomic counters observed by the shared login filter.
type Stats struct {
	Checks int64
	Denied int64
	Errors int64
}

// Option configures a SharedFilter.
type Option func(*SharedFilter)

// WithMeter sets the OpenTelemetry meter used for shared login filter metrics.
func WithMeter(meter metric.Meter) Option {
	return func(f *SharedFilter) {
		f.meter = meter
	}
}

// loginFilterLuaScript atomically checks admission and updates peer login state
// using Redis/Valkey server TIME so concurrent attempts across Management replicas
// share one linearizable state machine without a check-then-update race.
//
//nolint:dupword // Lua syntax uses consecutive "end" keywords to close nested blocks.
var loginFilterLuaScript = redis.NewScript(`
local key = KEYS[1]
local meta_hash = ARGV[1]
local mode = tonumber(ARGV[2])
local reconn_threshold_ms = tonumber(ARGV[3])
local base_block_ms = tonumber(ARGV[4])
local reconn_limit = tonumber(ARGV[5])
local meta_change_limit = tonumber(ARGV[6])
local max_ban_level = tonumber(ARGV[7])
local min_ttl_ms = tonumber(ARGV[8])

local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

local vals = redis.call('HMGET', key,
	'current_hash',
	'session_counter',
	'session_start_ms',
	'last_seen_ms',
	'is_banned',
	'ban_level',
	'ban_expires_at_ms',
	'meta_change_counter',
	'meta_change_window_start_ms'
)

local exists = vals[1] ~= false
local allowed = 1

local current_hash = ''
local session_counter = 0
local session_start_ms = 0
local last_seen_ms = 0
local is_banned = 0
local ban_level = 0
local ban_expires_at_ms = 0
local meta_change_counter = 0
local meta_change_window_start_ms = 0

if exists then
	current_hash = vals[1]
	session_counter = tonumber(vals[2]) or 0
	session_start_ms = tonumber(vals[3]) or 0
	last_seen_ms = tonumber(vals[4]) or 0
	is_banned = tonumber(vals[5]) or 0
	ban_level = tonumber(vals[6]) or 0
	ban_expires_at_ms = tonumber(vals[7]) or 0
	meta_change_counter = tonumber(vals[8]) or 0
	meta_change_window_start_ms = tonumber(vals[9]) or 0

	if is_banned == 1 and now_ms < ban_expires_at_ms then
		allowed = 0
	elseif meta_hash ~= current_hash then
		if now_ms < (meta_change_window_start_ms + reconn_threshold_ms) and meta_change_counter >= meta_change_limit then
			allowed = 0
		end
	end
end

if mode == 0 then
	return allowed
end

if allowed == 0 and mode == 1 then
	return 0
end

if not exists then
	current_hash = meta_hash
	session_counter = 1
	session_start_ms = now_ms
	last_seen_ms = now_ms
	is_banned = 0
	ban_level = 0
	ban_expires_at_ms = 0
	meta_change_counter = 1
	meta_change_window_start_ms = now_ms
else
	if is_banned == 1 then
		if now_ms < ban_expires_at_ms then
			return allowed
		end
		is_banned = 0
	end

	local quiet_since_ms = last_seen_ms
	if ban_expires_at_ms > quiet_since_ms then
		quiet_since_ms = ban_expires_at_ms
	end
	if ban_level > 0 and (now_ms - quiet_since_ms) > (2 * base_block_ms) then
		ban_level = 0
	end

	if meta_hash ~= current_hash then
		if now_ms > (meta_change_window_start_ms + reconn_threshold_ms) then
			meta_change_window_start_ms = now_ms
			meta_change_counter = 1
		else
			meta_change_counter = meta_change_counter + 1
		end
		current_hash = meta_hash
		session_counter = 1
		session_start_ms = now_ms
		last_seen_ms = now_ms
	else
		if (now_ms - session_start_ms) >= reconn_threshold_ms then
			session_start_ms = now_ms
			session_counter = 0
		end

		session_counter = session_counter + 1
		if session_counter > reconn_limit then
			is_banned = 1
			if ban_level < max_ban_level then
				ban_level = ban_level + 1
			end
			local duration_ms = math.floor(base_block_ms * (2 ^ (ban_level - 1)))
			ban_expires_at_ms = now_ms + duration_ms
			session_counter = 0
			session_start_ms = now_ms
		end
		last_seen_ms = now_ms
	end
end

local ttl_ms = min_ttl_ms
if is_banned == 1 and ban_expires_at_ms > now_ms then
	local required_ms = (ban_expires_at_ms - now_ms) + (2 * base_block_ms) + reconn_threshold_ms
	if required_ms > ttl_ms then
		ttl_ms = required_ms
	end
end
if ttl_ms < 1 then
	ttl_ms = 1
end

redis.call('HSET', key,
	'current_hash', current_hash,
	'session_counter', tostring(session_counter),
	'session_start_ms', tostring(math.floor(session_start_ms)),
	'last_seen_ms', tostring(math.floor(last_seen_ms)),
	'is_banned', tostring(is_banned),
	'ban_level', tostring(ban_level),
	'ban_expires_at_ms', tostring(math.floor(ban_expires_at_ms)),
	'meta_change_counter', tostring(meta_change_counter),
	'meta_change_window_start_ms', tostring(math.floor(meta_change_window_start_ms))
)
redis.call('PEXPIRE', key, math.floor(ttl_ms))

return allowed
`)

// SharedFilter enforces peer login throttling and bans across Management replicas
// using an atomic Lua script executed on Valkey or Redis.
type SharedFilter struct {
	scripter redis.Scripter
	cfg      Config
	meter    metric.Meter

	checksCounter metric.Int64Counter
	deniedCounter metric.Int64Counter
	errorsCounter metric.Int64Counter

	checks atomic.Int64
	denied atomic.Int64
	errs   atomic.Int64
}

// NewSharedFilter constructs a SharedFilter backed by a Redis/Valkey Scripter.
func NewSharedFilter(scripter redis.Scripter, cfg Config, opts ...Option) (*SharedFilter, error) {
	if scripter == nil {
		return nil, errors.New("redis scripter is required for HA shared login filter")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	f := &SharedFilter{
		scripter: scripter,
		cfg:      cfg,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(f)
		}
	}
	if f.meter == nil {
		f.meter = noop.NewMeterProvider().Meter("gannet.ha.loginfilter")
	}

	var err error
	if f.checksCounter, err = f.meter.Int64Counter("gannet_ha_loginfilter_checks_total"); err != nil {
		return nil, fmt.Errorf("register loginfilter checks counter: %w", err)
	}
	if f.deniedCounter, err = f.meter.Int64Counter("gannet_ha_loginfilter_denied_total"); err != nil {
		return nil, fmt.Errorf("register loginfilter denied counter: %w", err)
	}
	if f.errorsCounter, err = f.meter.Int64Counter("gannet_ha_loginfilter_errors_total"); err != nil {
		return nil, fmt.Errorf("register loginfilter errors counter: %w", err)
	}

	return f, nil
}

// KeyForPeer returns the deterministic, hashed Redis key for a peer public key.
func KeyForPeer(wgPubKey string) string {
	sum := sha256.Sum256([]byte(wgPubKey))
	return keyPrefix + hex.EncodeToString(sum[:])
}

// Check evaluates whether a peer with wgPubKey and metaHash is currently permitted
// to log in without modifying stored state.
func (f *SharedFilter) Check(ctx context.Context, wgPubKey string, metaHash uint64) (bool, error) {
	return f.run(ctx, wgPubKey, metaHash, modeCheckOnly)
}

// CheckAndRecord atomically checks admission and updates the peer's throttling/ban state
// in a single Redis/Valkey Lua script execution. When blockOnDeny is true, denied attempts
// do not mutate stored state; when blockOnDeny is false (advisory mode), state transitions
// continue to be recorded as in standalone mode.
func (f *SharedFilter) CheckAndRecord(ctx context.Context, wgPubKey string, metaHash uint64, blockOnDeny bool) (bool, error) {
	mode := modeAdvisoryAndRecord
	if blockOnDeny {
		mode = modeCheckAndRecord
	}
	return f.run(ctx, wgPubKey, metaHash, mode)
}

// Stats returns a snapshot of filter check, denial, and dependency error counts.
func (f *SharedFilter) Stats() Stats {
	return Stats{
		Checks: f.checks.Load(),
		Denied: f.denied.Load(),
		Errors: f.errs.Load(),
	}
}

func (f *SharedFilter) run(ctx context.Context, wgPubKey string, metaHash uint64, mode int) (bool, error) {
	if wgPubKey == "" {
		f.recordError(ctx)
		return false, ErrEmptyPeerKey
	}

	f.checks.Add(1)
	f.checksCounter.Add(ctx, 1)

	reconnMs := max(f.cfg.ReconnThreshold.Milliseconds(), 1)
	baseBlockMs := max(f.cfg.BaseBlockDuration.Milliseconds(), 1)
	minTTLMs := max(f.cfg.KeyTTL().Milliseconds(), 1)

	key := KeyForPeer(wgPubKey)
	res, err := loginFilterLuaScript.Run(
		ctx,
		f.scripter,
		[]string{key},
		strconv.FormatUint(metaHash, 10),
		mode,
		reconnMs,
		baseBlockMs,
		f.cfg.ReconnLimitForBan,
		f.cfg.MetaChangeLimit,
		f.cfg.MaxBanLevel,
		minTTLMs,
	).Int64()
	if err != nil {
		f.recordError(ctx)
		return false, fmt.Errorf("shared login filter eval: %w", redact.Error(err))
	}

	if res == 1 {
		return true, nil
	}
	if res == 0 {
		f.denied.Add(1)
		f.deniedCounter.Add(ctx, 1)
		return false, nil
	}

	f.recordError(ctx)
	return false, fmt.Errorf("shared login filter unexpected result %d", res)
}

func (f *SharedFilter) recordError(ctx context.Context) {
	f.errs.Add(1)
	f.errorsCounter.Add(ctx, 1)
}
