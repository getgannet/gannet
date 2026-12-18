package cache_test

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/cache"
)

func assertGetDelConsumedOnce(ctx context.Context, t *testing.T, stores []cache.Store, key, value string) {
	t.Helper()

	const getDelAttempts = 64

	type getDelResult struct {
		value string
		found bool
		err   error
	}

	start := make(chan struct{})
	results := make(chan getDelResult, getDelAttempts)
	for i := range getDelAttempts {
		cacheStore := stores[i%len(stores)]
		go func() {
			<-start
			value, found, err := cacheStore.GetDel(ctx, key)
			results <- getDelResult{value: value, found: found, err: err}
		}()
	}
	close(start)

	consumers := 0
	for range getDelAttempts {
		result := <-results
		require.NoError(t, result.err, "concurrent GetDel failed")
		if !result.found {
			continue
		}
		consumers++
		require.Equal(t, value, result.value, "consumed value doesn't match testing data")
	}
	require.Equal(t, 1, consumers, "expected exactly one consumer")
}

func assertGetDelMisses(ctx context.Context, t *testing.T, cacheStore cache.Store, key string) {
	t.Helper()

	value, found, err := cacheStore.GetDel(ctx, key)
	require.NoError(t, err, "GetDel on a missing key should not error")
	require.False(t, found, "GetDel should not find key %q, got value %q", key, value)
	require.Empty(t, value, "GetDel should return an empty value when not found")
}

func TestNewRequiredRedisStoreNeverFallsBackToMemory(t *testing.T) {
	ctx := context.Background()

	t.Run("empty address fails", func(t *testing.T) {
		st, err := cache.NewRequiredRedisStore(ctx, "", 10)
		require.Error(t, err)
		assert.Nil(t, st)
	})

	t.Run("invalid url redacts credentials", func(t *testing.T) {
		st, err := cache.NewRequiredRedisStore(ctx, "http://user:topsecret@valkey:6379/0", 10)
		require.Error(t, err)
		assert.Nil(t, st)
		assert.NotContains(t, err.Error(), "topsecret")
	})

	t.Run("unreachable endpoint fails and redacts credentials", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		closedAddr := ln.Addr().String()
		require.NoError(t, ln.Close())

		st, err := cache.NewRequiredRedisStore(ctx, "redis://default:valkeysecret@"+closedAddr+"/0", 10)
		require.Error(t, err)
		assert.Nil(t, st)
		assert.NotContains(t, err.Error(), "valkeysecret")
	})
}
