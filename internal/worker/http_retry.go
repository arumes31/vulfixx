package worker

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

// RetryConfig defines the configuration for the DoWithRetry helper.
type RetryConfig struct {
	MaxRetries  int
	MaxWait     time.Duration
	ShouldRetry func(resp *http.Response, err error, attempt int) (bool, time.Duration)
	Label       string
}

// DefaultShouldRetry is a standard implementation of ShouldRetry that handles 429 Too Many Requests.
func DefaultShouldRetry(resp *http.Response, err error, attempt int) (bool, time.Duration) {
	if err != nil {
		return false, 0
	}
	if resp == nil {
		return false, 0
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return true, retryAfter(resp, 5*time.Second)
	}
	return false, 0
}

// retryAfter returns the wait a 429 response asks for in its Retry-After header
// (in seconds), or def when the header is missing, unparsable or not positive:
// "Retry-After: 0" would otherwise retry immediately and burn every attempt.
func retryAfter(resp *http.Response, def time.Duration) time.Duration {
	if seconds, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	return def
}

// DoWithRetry executes an HTTP request with retry logic based on the provided configuration.
func DoWithRetry(ctx context.Context, client HTTPClient, config RetryConfig, reqFunc func() (*http.Request, error)) (*http.Response, error) {
	maxRetries := config.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}

	for attempt := 0; attempt < maxRetries; attempt++ {
		req, err := reqFunc()
		if err != nil {
			return nil, err
		}

		resp, err := client.Do(req)

		shouldRetry, waitTime := config.ShouldRetry(resp, err, attempt)
		// Out of attempts: hand back the last response unread instead of waiting again.
		if !shouldRetry || attempt == maxRetries-1 {
			return resp, err
		}

		// We are going to retry, so close the current response body if it exists
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}

		if config.MaxWait > 0 && waitTime > config.MaxWait {
			waitTime = config.MaxWait
		}

		slog.Warn("Worker: Retrying request",
			"label", config.Label,
			"attempt", attempt+1,
			"max_retries", maxRetries,
			"wait_time", waitTime,
			"status", func() string {
				if resp != nil {
					return resp.Status
				}
				return "error"
			}(),
			"error", err)

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(waitTime):
			continue
		}
	}

	return nil, nil // unreachable: the last attempt always returns inside the loop
}
