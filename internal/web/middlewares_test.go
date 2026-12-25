package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pashagolub/pgxmock/v6"
	goredis "github.com/redis/go-redis/v9"
	"github.com/ulule/limiter/v3/drivers/store/memory"
	limiter_redis "github.com/ulule/limiter/v3/drivers/store/redis"
)

// The rate limiter must use Redis for cluster clients too (they used to fall
// back silently to a per-process memory store).
var _ limiter_redis.Client = (*goredis.ClusterClient)(nil)

func TestGetLimiter_UsesRedisStore(t *testing.T) {
	mock, _ := pgxmock.NewPool()
	defer mock.Close()
	app := setupTestApp(t, mock)
	if _, isMemory := app.getLimiter().Store.(*memory.Store); isMemory {
		t.Errorf("expected the Redis store, got the in-memory fallback")
	}
}

func TestRateLimitMiddleware_RedisStore(t *testing.T) {
	mock, _ := pgxmock.NewPool()
	defer mock.Close()
	app := setupTestApp(t, mock)

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	middleware := app.RateLimitMiddleware(next)
	req, _ := http.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.168.1.1:12345"

	// Limiter has burst of 10.
	for i := 0; i < 10; i++ {
		rr := httptest.NewRecorder()
		middleware.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("request %d should have been allowed", i)
		}
	}

	// 11th request should be rate limited
	rr := httptest.NewRecorder()
	middleware.ServeHTTP(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429 Too Many Requests, got %d", rr.Code)
	}
}
