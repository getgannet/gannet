package cache

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/eko/gocache/lib/v4/store"
	"github.com/redis/go-redis/v9"
)

// RedisStoreEnvVar is the environment variable that determines if a redis store should be used.
// The value should follow redis URL format. https://github.com/redis/redis-specifications/blob/master/uri/redis.txt
const RedisStoreEnvVar = "NB_CACHE_REDIS_ADDRESS"

// legacyIdPCacheRedisEnvVar is the previous environment variable used for IDP cache.
const legacyIdPCacheRedisEnvVar = "NB_IDP_CACHE_REDIS_ADDRESS"

const (
	// DefaultStoreMaxTimeout is the default max timeout for the shared cache store.
	DefaultStoreMaxTimeout = 7 * 24 * time.Hour
	// DefaultStoreCleanupInterval is the default cleanup interval for the shared cache store.
	DefaultStoreCleanupInterval = 30 * time.Minute
	// DefaultStoreMaxConn is the default max connections for the shared cache store.
	DefaultStoreMaxConn = 1000
)

// Store extends the shared cache interface with conditional and consuming operations.
type Store interface {
	store.StoreInterface
	// SetNX stores a value with a TTL only when the key does not exist.
	SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error)
	// GetDel reads a value and removes it, so only one caller can consume a key.
	GetDel(ctx context.Context, key string) (value string, found bool, err error)
}

// HealthChecker is implemented by cache stores that support live health probes.
type HealthChecker interface {
	Ping(ctx context.Context) error
}

// ScripterProvider is implemented by Redis/Valkey-backed cache stores that support
// atomic server-side Lua script execution. In-memory cache stores intentionally do
// not implement this interface.
type ScripterProvider interface {
	RedisScripter() redis.Scripter
}

// NewStore creates a new cache store with the given max timeout and cleanup interval. It checks for the environment Variable RedisStoreEnvVar
// to determine if a redis store should be used. If the environment variable is set, it will attempt to connect to the redis store.
func NewStore(ctx context.Context, maxTimeout, cleanupInterval time.Duration, maxConn int) (Store, error) {
	redisAddr := GetAddrFromEnv()
	if redisAddr != "" {
		return getRedisStore(ctx, redisAddr, maxConn)
	}
	return newMemoryStore(maxTimeout, cleanupInterval), nil
}

// NewRequiredRedisStore creates a Redis/Valkey-backed cache store from redisAddr
// and fails if redisAddr is empty or unreachable. It never falls back to memory.
func NewRequiredRedisStore(ctx context.Context, redisAddr string, maxConn int) (Store, error) {
	trimmed := strings.TrimSpace(redisAddr)
	if trimmed == "" {
		return nil, errors.New("shared Redis/Valkey cache address is required")
	}
	return getRedisStore(ctx, trimmed, maxConn)
}

// GetAddrFromEnv returns the redis address from the environment variable RedisStoreEnvVar or its legacy counterpart.
func GetAddrFromEnv() string {
	addr := os.Getenv(RedisStoreEnvVar)
	if addr == "" {
		addr = os.Getenv(legacyIdPCacheRedisEnvVar)
	}
	return addr
}
