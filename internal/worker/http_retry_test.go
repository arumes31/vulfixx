package worker

import (
	"context"
	"cve-tracker/internal/db"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/pashagolub/pgxmock/v6"
	"github.com/redis/go-redis/v9"
)

type mockHTTPClient struct {
	responses []*http.Response
	errs      []error
	calls     int
}

func (m *mockHTTPClient) Do(req *http.Request) (*http.Response, error) {
	if m.calls >= len(m.responses) {
		return nil, fmt.Errorf("unexpected call")
	}
	resp := m.responses[m.calls]
	err := m.errs[m.calls]
	m.calls++
	return resp, err
}

func TestDoWithRetry_Success(t *testing.T) {
	client := &mockHTTPClient{
		responses: []*http.Response{
			{StatusCode: http.StatusOK},
		},
		errs: []error{nil},
	}

	resp, err := DoWithRetry(context.Background(), client, RetryConfig{
		MaxRetries:  3,
		ShouldRetry: DefaultShouldRetry,
	}, func() (*http.Request, error) {
		return http.NewRequest("GET", "http://example.com", nil)
	})

	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	if client.calls != 1 {
		t.Fatalf("expected 1 call, got %d", client.calls)
	}
}

func TestDoWithRetry_RetryThenSuccess(t *testing.T) {
	client := &mockHTTPClient{
		responses: []*http.Response{
			{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"1"}}},
			{StatusCode: http.StatusOK},
		},
		errs: []error{nil, nil},
	}

	start := time.Now()
	resp, err := DoWithRetry(context.Background(), client, RetryConfig{
		MaxRetries:  3,
		ShouldRetry: DefaultShouldRetry,
	}, func() (*http.Request, error) {
		return http.NewRequest("GET", "http://example.com", nil)
	})
	duration := time.Since(start)

	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	if client.calls != 2 {
		t.Fatalf("expected 2 calls, got %d", client.calls)
	}
	if duration < 1*time.Second {
		t.Fatalf("expected at least 1s wait, got %v", duration)
	}
}

func TestDoWithRetry_MaxRetries(t *testing.T) {
	client := &mockHTTPClient{
		responses: []*http.Response{
			{StatusCode: http.StatusTooManyRequests},
			{StatusCode: http.StatusTooManyRequests},
			{StatusCode: http.StatusTooManyRequests},
		},
		errs: []error{nil, nil, nil},
	}

	resp, err := DoWithRetry(context.Background(), client, RetryConfig{
		MaxRetries: 3,
		ShouldRetry: func(resp *http.Response, err error, attempt int) (bool, time.Duration) {
			return true, 1 * time.Millisecond
		},
	}, func() (*http.Request, error) {
		return http.NewRequest("GET", "http://example.com", nil)
	})

	if err != nil {
		t.Fatalf("expected nil error (returning last response), got %v", err)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", resp.StatusCode)
	}
	if client.calls != 3 {
		t.Fatalf("expected 3 calls, got %d", client.calls)
	}
}

func TestGithubShouldRetry(t *testing.T) {
	tests := []struct {
		name        string
		resp        *http.Response
		err         error
		attempt     int
		wantRetry   bool
		minWaitSecs float64
	}{
		{
			name:      "Retry on error",
			err:       fmt.Errorf("network error"),
			attempt:   0,
			wantRetry: true,
		},
		{
			name:      "Retry on 403 with X-RateLimit-Reset",
			resp:      &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{"X-RateLimit-Reset": []string{fmt.Sprintf("%d", time.Now().Add(10*time.Second).Unix())}}},
			attempt:   0,
			wantRetry: true,
		},
		{
			name:      "Retry on 500",
			resp:      &http.Response{StatusCode: http.StatusInternalServerError},
			attempt:   0,
			wantRetry: true,
		},
		{
			name:      "No retry on 200",
			resp:      &http.Response{StatusCode: http.StatusOK},
			attempt:   0,
			wantRetry: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			retry, wait := githubShouldRetry(tt.resp, tt.err, tt.attempt)
			if retry != tt.wantRetry {
				t.Errorf("githubShouldRetry() retry = %v, want %v", retry, tt.wantRetry)
			}
			if retry && wait <= 0 {
				t.Errorf("githubShouldRetry() wait = %v, want > 0", wait)
			}
		})
	}
}

func TestWorkerSync_GitHub_RateLimit(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis.Run failed: %v", err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	callCount := 0
	httpClient := &MockHTTPClient{
		DoFunc: func(req *http.Request) (*http.Response, error) {
			callCount++
			if callCount == 1 {
				// Simulate rate limit
				return &http.Response{
					StatusCode: http.StatusForbidden,
					Header:     http.Header{"X-RateLimit-Reset": []string{"0"}},
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"total_count": 42}`)),
			}, nil
		},
	}

	w := NewWorker(mock, rdb, &EmailSenderMock{}, httpClient)

	mock.ExpectQuery("SELECT cve_id FROM cves").WithArgs(githubSyncLimit).WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("CVE-LIMIT-1"))
	mock.ExpectBegin()
	mock.ExpectBatch().ExpectExec("UPDATE cves SET github_poc_count = \\$1, github_poc_repos = \\$2, github_last_updated = NOW\\(\\) WHERE cve_id = \\$3").WithArgs(42, pgxmock.AnyArg(), "CVE-LIMIT-1").WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()
	mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("github_buzz_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))

	// Speed up the test
	originalGithubSyncDelay := githubSyncDelay
	githubSyncDelay = 0
	defer func() { githubSyncDelay = originalGithubSyncDelay }()

	w.syncGitHubBuzz(context.Background())

	if callCount < 2 {
		t.Errorf("expected GitHub retry, but only called %d times", callCount)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestRetryAfter(t *testing.T) {
	for header, want := range map[string]time.Duration{"": 5 * time.Second, "0": 5 * time.Second, "-3": 5 * time.Second, "abc": 5 * time.Second, "7": 7 * time.Second} {
		resp := &http.Response{Header: http.Header{"Retry-After": []string{header}}}
		if got := retryAfter(resp, 5*time.Second); got != want {
			t.Errorf("Retry-After %q: got %v, want %v", header, got, want)
		}
	}
}

// The last attempt returns its response unread and does not wait again.
func TestDoWithRetry_LastAttemptReturnsResponse(t *testing.T) {
	calls := 0
	client := &MockHTTPClient{DoFunc: func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("slow down"))}, nil
	}}
	start := time.Now()
	resp, err := DoWithRetry(context.Background(), client, RetryConfig{
		MaxRetries:  2,
		ShouldRetry: func(*http.Response, error, int) (bool, time.Duration) { return true, 50 * time.Millisecond },
	}, func() (*http.Request, error) { return http.NewRequest("GET", "http://example.invalid", nil) })
	if err != nil || resp == nil {
		t.Fatalf("got %v, %v", resp, err)
	}
	if body, _ := io.ReadAll(resp.Body); string(body) != "slow down" {
		t.Errorf("last response body should be readable, got %q", body)
	}
	if calls != 2 || time.Since(start) > 40*time.Millisecond*2 {
		t.Errorf("calls=%d elapsed=%v: expected 2 calls and a single wait", calls, time.Since(start))
	}
}
