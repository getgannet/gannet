package cache

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/eko/gocache/lib/v4/store"
	redisstore "github.com/eko/gocache/store/redis/v4"
	"github.com/redis/go-redis/v9"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/shared/ha/redact"
)

type redisStore struct {
	store.StoreInterface
	client *redis.Client
}

func getRedisStore(ctx context.Context, redisEnvAddr string, maxConn int) (Store, error) {
	options, err := redis.ParseURL(redisEnvAddr)
	if err != nil {
		return nil, fmt.Errorf("parse redis cache url %s: %s", redact.URL(redisEnvAddr), redact.ErrorString(err))
	}

	options.MaxIdleConns = int(math.Ceil(float64(maxConn) * 0.5)) // 50% of max conns
	options.MinIdleConns = int(math.Ceil(float64(maxConn) * 0.1)) // 10% of max conns
	options.MaxActiveConns = maxConn
	options.ConnMaxIdleTime = 30 * time.Minute
	options.ConnMaxLifetime = 0
	options.PoolTimeout = 10 * time.Second
	redisClient := redis.NewClient(options)
	subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	_, err = redisClient.Ping(subCtx).Result()
	if err != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("ping redis cache %s: %w", redact.URL(redisEnvAddr), redact.Error(err))
	}

	log.WithContext(subCtx).Infof("using redis cache at %s", options.Addr)

	return &redisStore{
		StoreInterface: redisstore.NewRedis(redisClient),
		client:         redisClient,
	}, nil
}

// Ping verifies live connectivity to the Redis-compatible cache server.
func (s *redisStore) Ping(ctx context.Context) error {
	if err := s.client.Ping(ctx).Err(); err != nil {
		return redact.Error(err)
	}
	return nil
}

// Close closes the underlying Redis client connection pool.
func (s *redisStore) Close() error {
	return s.client.Close()
}

// RedisScripter returns the underlying go-redis Scripter for atomic Lua execution.
func (s *redisStore) RedisScripter() redis.Scripter {
	return s.client
}

func (s *redisStore) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	return s.client.SetNX(ctx, key, value, ttl).Result()
}

func (s *redisStore) GetDel(ctx context.Context, key string) (string, bool, error) {
	value, err := s.client.GetDel(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}
