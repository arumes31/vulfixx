package web

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/ulule/limiter/v3"
	"github.com/ulule/limiter/v3/drivers/store/memory"
	limiter_redis "github.com/ulule/limiter/v3/drivers/store/redis"
)

func (a *App) getLimiter() *limiter.Limiter {
	a.rateLimiterMu.Lock()
	defer a.rateLimiterMu.Unlock()

	if a.rateLimiter != nil {
		return a.rateLimiter
	}

	// Define rate: 10 requests per second
	// (this matches the burst of 10 requests that TestRateLimitMiddleware expects)
	rate := limiter.Rate{
		Period: 1 * time.Second,
		Limit:  10,
	}

	var store limiter.Store
	if a.Redis != nil {
		// Single-node, sentinel and cluster clients all satisfy the store's interface.
		if client, ok := a.Redis.(limiter_redis.Client); ok {
			var err error
			store, err = limiter_redis.NewStoreWithOptions(client, limiter.StoreOptions{
				Prefix: "vulfixx_rate_limit:",
			})
			if err != nil {
				slog.Warn("Rate limiter falling back to per-process memory store: Redis store init failed", "error", err)
			}
		} else {
			slog.Warn("Rate limiter falling back to per-process memory store: Redis client type not supported")
		}
	}
	if store == nil {
		store = memory.NewStore()
	}

	a.rateLimiter = limiter.New(store, rate)
	return a.rateLimiter
}

func (a *App) RateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := a.GetClientIP(r)
		l := a.getLimiter()

		// Keyed by /64 for IPv6, like the login counters, so one allocation is one client.
		limitCtx, err := l.Get(r.Context(), rateLimitSubject(ip))
		if err != nil {
			// Fallback to next handler if rate limiting fails to prevent blocking user traffic
			next.ServeHTTP(w, r)
			return
		}

		if limitCtx.Reached {
			http.Error(w, "Too many requests", http.StatusTooManyRequests)
			return
		}

		next.ServeHTTP(w, r)
	})
}
