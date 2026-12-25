package worker

import (
	"context"
	"cve-tracker/internal/models"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/hibiken/asynq"
	"github.com/pashagolub/pgxmock/v6"
	"github.com/redis/go-redis/v9"
)

// useFixedClock pins the flush-window clock to a moment two days ahead, so
// windows never straddle a boundary during a test and tasks stay "scheduled".
func useFixedClock(t *testing.T) time.Time {
	t.Helper()
	fixed := time.Now().Add(48 * time.Hour).Truncate(24 * time.Hour).Add(10*time.Minute + 30*time.Second)
	old := clockNow
	clockNow = func() time.Time { return fixed }
	t.Cleanup(func() { clockNow = old })
	return fixed
}

type bufferEnv struct {
	mr        *miniredis.Miniredis
	rdb       *redis.Client
	client    *asynq.Client
	inspector *asynq.Inspector
}

func newBufferEnv(t *testing.T) *bufferEnv {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	opt := asynq.RedisClientOpt{Addr: mr.Addr()}
	client := asynq.NewClient(opt)
	t.Cleanup(func() { _ = client.Close() })
	inspector := asynq.NewInspector(opt)
	t.Cleanup(func() { _ = inspector.Close() })
	return &bufferEnv{mr: mr, rdb: rdb, client: client, inspector: inspector}
}

func (e *bufferEnv) scheduled(t *testing.T) map[string]*asynq.TaskInfo {
	t.Helper()
	tasks, err := e.inspector.ListScheduledTasks("default")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := e.inspector.ListPendingTasks("default")
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]*asynq.TaskInfo)
	for _, task := range append(tasks, pending...) {
		if prev, dup := out[string(task.Payload)]; dup {
			t.Fatalf("two tasks (%s, %s) share payload %s", prev.ID, task.ID, task.Payload)
		}
		out[string(task.Payload)] = task
	}
	return out
}

// expectUserEmail answers the address lookup every flush makes.
func expectUserEmail(mock pgxmock.PgxPoolIface, userID int) {
	mock.ExpectQuery("SELECT email FROM users WHERE id =").WithArgs(userID).
		WillReturnRows(pgxmock.NewRows([]string{"email"}).AddRow("u@example.com"))
}

func flushJSON(p flushPayload) string { return string(mustJSONNoT(p)) }

func mustJSONNoT(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestBufferAlert_SchedulesPersistedFlushWithoutSecrets(t *testing.T) {
	fixed := useFixedClock(t)
	e := newBufferEnv(t)
	w := &Worker{Redis: e.rdb, AsynqClient: e.client}
	ctx := context.Background()
	sub := models.UserSubscription{ID: 7, UserID: 1, AggregationMode: "hourly", EnableSlack: true, SlackWebhookURL: "https://hooks.slack.com/services/T/B/SECRET"}

	for _, id := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		if !w.bufferAlert(ctx, 1, &models.CVE{CVEID: id, CVSSScore: 5}, sub, "u@example.com", "") {
			t.Fatalf("bufferAlert(%s) failed", id)
		}
	}

	blobs, _ := e.rdb.LRange(ctx, "alert_buffer:1:hourly", 0, -1).Result()
	if len(blobs) != 2 {
		t.Fatalf("buffered %d alerts, want 2", len(blobs))
	}
	for _, b := range blobs {
		if strings.Contains(b, "SECRET") || strings.Contains(b, "hooks.slack.com") || strings.Contains(b, "u@example.com") {
			t.Errorf("buffer entry contains a webhook URL or an address: %s", b)
		}
		if !strings.Contains(b, `"sub_id":7`) {
			t.Errorf("buffer entry lacks sub_id: %s", b)
		}
	}

	// Both alerts share one flush task for the window (TaskID conflict = already scheduled).
	end := fixed.Truncate(time.Hour).Add(time.Hour)
	tasks := e.scheduled(t)
	want := flushJSON(flushPayload{UserID: 1, Mode: "hourly", WindowEnd: end.Unix()})
	if len(tasks) != 1 || tasks[want] == nil || !tasks[want].NextProcessAt.Equal(end) {
		t.Fatalf("scheduled tasks = %v, want one flush %s at %v", tasks, want, end)
	}
}

// An hourly and a daily subscription of one user must not share a buffer, or
// the hourly flush would deliver the daily digest early.
func TestBufferAlert_SeparatesModes(t *testing.T) {
	t.Setenv("TEST_MODE", "1")
	fixed := useFixedClock(t)
	e := newBufferEnv(t)
	ctx := context.Background()
	mailer := &EmailSenderMock{}
	mock, _ := pgxmock.NewPool()
	defer mock.Close()
	w := &Worker{Pool: mock, Redis: e.rdb, AsynqClient: e.client, Mailer: mailer}

	w.bufferAlert(ctx, 1, &models.CVE{CVEID: "CVE-H", CVSSScore: 5}, models.UserSubscription{UserID: 1, AggregationMode: "hourly"}, "u@example.com", "")
	w.bufferAlert(ctx, 1, &models.CVE{CVEID: "CVE-D", CVSSScore: 5}, models.UserSubscription{UserID: 1, AggregationMode: "daily"}, "u@example.com", "")

	if len(e.scheduled(t)) != 2 {
		t.Fatalf("want one flush task per mode, got %v", e.scheduled(t))
	}
	hourly := flushPayload{UserID: 1, Mode: "hourly", WindowEnd: fixed.Truncate(time.Hour).Add(time.Hour).Unix()}
	expectUserEmail(mock, 1)
	if err := w.processUserBuffer(ctx, hourly, hourly.inflightKey()); err != nil {
		t.Fatal(err)
	}
	if mailer.Count != 1 || !strings.Contains(mailer.LastSubject, "CVE-H") {
		t.Errorf("hourly flush sent %d mails (last %q), want the hourly alert only", mailer.Count, mailer.LastSubject)
	}
	if n, _ := e.rdb.LLen(ctx, "alert_buffer:1:daily").Result(); n != 1 {
		t.Errorf("daily buffer length = %d, want 1 (untouched by the hourly flush)", n)
	}
}

func TestScheduleExistingBuffers_RecoversLeftoverEntries(t *testing.T) {
	fixed := useFixedClock(t)
	e := newBufferEnv(t)
	ctx := context.Background()

	// User 5: legacy key, old format (embedded sub, timer lost on restart).
	// User 6: legacy key, current format. User 7: per-mode key.
	// User 8: an in-flight batch whose task is gone.
	e.rdb.RPush(ctx, "alert_buffer:5", `{"cve":{"cve_id":"CVE-1"},"sub":{"id":3}}`)
	e.rdb.RPush(ctx, "alert_buffer:6", `{"cve":{"cve_id":"CVE-2"},"sub_id":4}`)
	e.rdb.RPush(ctx, "alert_buffer:7:hourly", `{"cve":{"cve_id":"CVE-3"},"sub_id":5}`)
	e.rdb.RPush(ctx, "alert_buffer_inflight:8:daily:1700000000", `{"cve":{"cve_id":"CVE-4"},"sub_id":6}`)
	(&Worker{Redis: e.rdb, AsynqClient: e.client}).scheduleExistingBuffers(ctx)

	minute := fixed.Truncate(time.Minute).Add(time.Minute)
	day := fixed.Truncate(24 * time.Hour).Add(24 * time.Hour)
	want := map[string]time.Time{
		flushJSON(flushPayload{UserID: 5, Mode: legacyBufferMode, WindowEnd: minute.Unix()}): minute,
		flushJSON(flushPayload{UserID: 6, Mode: legacyBufferMode, WindowEnd: day.Unix()}):    day,
		flushJSON(flushPayload{UserID: 7, Mode: "hourly", WindowEnd: day.Unix()}):            day,
		flushJSON(flushPayload{UserID: 8, Mode: "daily", WindowEnd: 1700000000}):             fixed.Add(bufferTimeHigh),
	}
	got := e.scheduled(t)
	if len(got) != len(want) {
		t.Fatalf("scheduled tasks = %v, want %v", got, want)
	}
	for payload, at := range want {
		if task := got[payload]; task == nil || !task.NextProcessAt.Equal(at) {
			t.Errorf("flush %s: got %+v, want at %v", payload, task, at)
		}
	}
}

// A recovery pass that fails (queue unreachable) is retried with backoff
// instead of leaving the leftovers unscheduled until the next restart.
func TestScheduleExistingBuffers_RetriesUntilQueueIsBack(t *testing.T) {
	useFixedClock(t)
	oldBackoff := recoveryBackoff
	recoveryBackoff = 10 * time.Millisecond
	t.Cleanup(func() { recoveryBackoff = oldBackoff })

	e := newBufferEnv(t)
	e.rdb.RPush(context.Background(), "alert_buffer:7:hourly", `{"cve":{"cve_id":"CVE-3"},"sub_id":5}`)

	queue := miniredis.NewMiniRedis()
	if err := queue.Start(); err != nil {
		t.Fatal(err)
	}
	defer queue.Close()
	queueOpt := asynq.RedisClientOpt{Addr: queue.Addr()}
	client := asynq.NewClient(queueOpt)
	defer client.Close()
	queue.Close() // down at startup

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		(&Worker{Redis: e.rdb, AsynqClient: client}).scheduleExistingBuffers(ctx)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	if err := queue.Restart(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("recovery did not finish after the queue came back")
	}
	inspector := asynq.NewInspector(queueOpt)
	defer inspector.Close()
	if tasks, _ := inspector.ListScheduledTasks("default"); len(tasks) != 1 {
		t.Errorf("scheduled tasks = %d, want 1", len(tasks))
	}
}

// failingMailer counts every attempt, failing them while Err is set.
type failingMailer struct {
	mu       sync.Mutex
	attempts int
	sent     int
	Err      error
	lastBody string
}

func (m *failingMailer) SendEmail(to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.attempts++
	if m.Err != nil {
		return m.Err
	}
	m.sent++
	m.lastBody = body
	return nil
}

var bufferSubCols = []string{"id", "user_id", "keyword", "webhook_url", "slack_webhook_url", "teams_webhook_url",
	"enable_email", "enable_webhook", "enable_slack", "enable_teams", "enable_browser_push"}

func TestProcessUserBuffer_HonoursChannelsAndRequeuesOnFailure(t *testing.T) {
	t.Setenv("TEST_MODE", "1")
	useFixedClock(t)
	e := newBufferEnv(t)
	ctx := context.Background()
	p := flushPayload{UserID: 1, Mode: "hourly", WindowEnd: 1}
	key, inflight := bufferKey(1, "hourly"), p.inflightKey()

	var slackHits atomic.Int32
	slack := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slackHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer slack.Close()

	t.Run("email_disabled_slack_enabled", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		mock.MatchExpectationsInOrder(false)
		mailer := &EmailSenderMock{}
		w := &Worker{Pool: mock, Redis: e.rdb, Mailer: mailer, webhookTransport: slack.Client().Transport}

		// New-format entry, and an old-format entry with an embedded (stale) URL:
		// both are resolved through the subscription row.
		newEntry := mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-1", CVSSScore: 5}, "email": "u@example.com", "sub_id": 7})
		oldEntry := mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-2", CVSSScore: 6}, "email": "u@example.com",
			"sub": models.UserSubscription{ID: 7, EnableEmail: true, EnableSlack: true, SlackWebhookURL: "https://stale.example.com/x"}})
		e.rdb.RPush(ctx, key, newEntry, oldEntry)

		expectUserEmail(mock, 1)
		// Legacy plaintext slack URL in the DB is used as-is.
		mock.ExpectQuery("SELECT id, user_id, COALESCE\\(keyword").WithArgs(7, 1).
			WillReturnRows(pgxmock.NewRows(bufferSubCols).AddRow(7, 1, "", "", slack.URL, "", false, false, true, false, false))
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(1, 7, 0, "slack", "success", "").
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		if err := w.processUserBuffer(ctx, p, inflight); err != nil {
			t.Fatalf("processUserBuffer: %v", err)
		}
		if mailer.Count != 0 {
			t.Errorf("emails sent = %d, want 0 (email disabled)", mailer.Count)
		}
		if slackHits.Load() != 1 {
			t.Errorf("slack posts = %d, want 1", slackHits.Load())
		}
		for _, k := range []string{key, inflight} {
			if n, _ := e.rdb.LLen(ctx, k).Result(); n != 0 {
				t.Errorf("%s length = %d, want 0", k, n)
			}
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
	})

	t.Run("smtp_failure_keeps_batch_for_retry", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		mock.MatchExpectationsInOrder(false)
		mailer := &failingMailer{Err: errors.New("smtp down")}
		w := &Worker{Pool: mock, Redis: e.rdb, Mailer: mailer}

		for i := 1; i <= 2; i++ {
			e.rdb.RPush(ctx, key, mustJSON(t, map[string]any{"cve": models.CVE{CVEID: fmt.Sprintf("CVE-%d", i)}, "email": "u@example.com", "asset_name": "web"}))
		}
		expectUserEmail(mock, 1)
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(1, 0, 0, "email", "failure", "smtp down").
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		if err := w.processUserBuffer(ctx, p, inflight); err == nil {
			t.Fatal("expected an error so the flush is retried")
		}
		if mailer.attempts != 1 {
			t.Errorf("SMTP attempts = %d, want 1 (one digest)", mailer.attempts)
		}
		kept, _ := e.rdb.LRange(ctx, inflight, 0, -1).Result()
		if len(kept) != 2 {
			t.Fatalf("in-flight length = %d, want 2 (alerts kept for the retry)", len(kept))
		}
		for _, b := range kept {
			if !strings.Contains(b, `"only":["email"]`) {
				t.Errorf("kept entry not restricted to the failed channel: %s", b)
			}
		}

		// The retry delivers exactly the kept alerts.
		mailer.Err = nil
		expectUserEmail(mock, 1)
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(1, 0, 0, "email", "success", "").
			WillReturnResult(pgxmock.NewResult("INSERT", 1))
		if err := w.processUserBuffer(ctx, p, inflight); err != nil {
			t.Fatalf("retry: %v", err)
		}
		if mailer.sent != 1 || !strings.Contains(mailer.lastBody, "CVE-1") || !strings.Contains(mailer.lastBody, "CVE-2") {
			t.Errorf("retry sent %d digests, want one with both alerts", mailer.sent)
		}
		if n, _ := e.rdb.Exists(ctx, inflight).Result(); n != 0 {
			t.Error("in-flight key should be gone after the retry delivered")
		}
	})
}

// A batch left in the in-flight key by a crash is delivered first; new alerts
// wait in the buffer and get their own flush.
func TestProcessUserBuffer_DeliversInflightBatchFirst(t *testing.T) {
	useFixedClock(t)
	e := newBufferEnv(t)
	ctx := context.Background()
	mailer := &EmailSenderMock{}
	mock, _ := pgxmock.NewPool()
	defer mock.Close()
	w := &Worker{Pool: mock, Redis: e.rdb, Mailer: mailer, AsynqClient: e.client}
	p := flushPayload{UserID: 1, Mode: "daily", WindowEnd: 1}

	e.rdb.RPush(ctx, p.inflightKey(), mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-A"}, "email": "u@example.com"}))
	e.rdb.RPush(ctx, bufferKey(1, "daily"), mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-B"}, "email": "u@example.com"}))

	expectUserEmail(mock, 1)
	if err := w.processUserBuffer(ctx, p, p.inflightKey()); err != nil {
		t.Fatal(err)
	}
	if mailer.Count != 1 || !strings.Contains(mailer.LastSubject, "CVE-A") {
		t.Errorf("sent %d mails (last %q), want only the in-flight CVE-A", mailer.Count, mailer.LastSubject)
	}
	if n, _ := e.rdb.LLen(ctx, bufferKey(1, "daily")).Result(); n != 1 {
		t.Errorf("buffer length = %d, want 1 (CVE-B waits)", n)
	}
	if len(e.scheduled(t)) != 1 {
		t.Errorf("want a follow-up flush for the waiting alert, got %v", e.scheduled(t))
	}
}

// Each destination gets only the alerts whose subscription enabled that channel.
func TestProcessUserBuffer_DigestPerDestination(t *testing.T) {
	t.Setenv("TEST_MODE", "1")
	useFixedClock(t)
	e := newBufferEnv(t)
	ctx := context.Background()

	var slackBody atomic.Value
	slack := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		slackBody.Store(string(b))
	}))
	defer slack.Close()

	mock, _ := pgxmock.NewPool()
	defer mock.Close()
	mock.MatchExpectationsInOrder(false)
	mock.ExpectQuery("SELECT id, user_id, COALESCE\\(keyword").WithArgs(7, 1).
		WillReturnRows(pgxmock.NewRows(bufferSubCols).AddRow(7, 1, "", "", "", "", true, false, false, false, false))
	mock.ExpectQuery("SELECT id, user_id, COALESCE\\(keyword").WithArgs(8, 1).
		WillReturnRows(pgxmock.NewRows(bufferSubCols).AddRow(8, 1, "", "", slack.URL, "", false, false, true, false, false))
	expectUserEmail(mock, 1)
	mailer := &EmailSenderMock{}
	w := &Worker{Pool: mock, Redis: e.rdb, Mailer: mailer, webhookTransport: slack.Client().Transport}

	key := bufferKey(1, "hourly")
	e.rdb.RPush(ctx, key,
		mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-EMAIL-1"}, "email": "u@example.com", "sub_id": 7}),
		mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-SLACK-2"}, "email": "u@example.com", "sub_id": 8}),
		mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-SLACK-3"}, "email": "u@example.com", "sub_id": 8}))
	p := flushPayload{UserID: 1, Mode: "hourly", WindowEnd: 1}
	if err := w.processUserBuffer(ctx, p, p.inflightKey()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mailer.LastBody, "CVE-EMAIL-1") || strings.Contains(mailer.LastBody, "CVE-SLACK") {
		t.Errorf("email digest should list only the email subscription's alert")
	}
	body, _ := slackBody.Load().(string)
	if !strings.Contains(body, "CVE-SLACK-2") || !strings.Contains(body, "CVE-SLACK-3") || strings.Contains(body, "CVE-EMAIL") {
		t.Errorf("slack digest = %q, want only the slack subscription's alerts", body)
	}
}

// When one webhook event fails, only that (destination, alert) pair is kept for
// the retry; the cap leaves the rest buffered with a follow-up flush.
func TestProcessUserBuffer_PartialWebhookFailureAndCap(t *testing.T) {
	t.Setenv("TEST_MODE", "1")
	useFixedClock(t)
	oldCap := maxFlushItems
	maxFlushItems = 2
	t.Cleanup(func() { maxFlushItems = oldCap })
	e := newBufferEnv(t)
	ctx := context.Background()

	var slackHits atomic.Int32
	slack := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { slackHits.Add(1) }))
	defer slack.Close()
	var hookHits atomic.Int32
	hook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hookHits.Add(1)
		var ev map[string]any
		_ = json.NewDecoder(r.Body).Decode(&ev)
		if ev["cve_id"] == "CVE-2" {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer hook.Close()

	mock, _ := pgxmock.NewPool()
	defer mock.Close()
	mock.MatchExpectationsInOrder(false)
	mock.ExpectQuery("SELECT id, user_id, COALESCE\\(keyword").WithArgs(7, 1).
		WillReturnRows(pgxmock.NewRows(bufferSubCols).AddRow(7, 1, "", hook.URL, slack.URL, "", false, true, true, false, false))
	expectUserEmail(mock, 1)
	w := &Worker{Pool: mock, Redis: e.rdb, Mailer: &EmailSenderMock{}, AsynqClient: e.client, WebhookSecret: "s", webhookTransport: slack.Client().Transport}

	key := bufferKey(1, "hourly")
	for i := 1; i <= 3; i++ {
		e.rdb.RPush(ctx, key, mustJSON(t, map[string]any{"cve": models.CVE{CVEID: fmt.Sprintf("CVE-%d", i)}, "email": "u@example.com", "sub_id": 7}))
	}
	p := flushPayload{UserID: 1, Mode: "hourly", WindowEnd: 1}
	if err := w.processUserBuffer(ctx, p, p.inflightKey()); err == nil {
		t.Fatal("expected an error so asynq retries the failed webhook event")
	}
	if hookHits.Load() != 2 || slackHits.Load() != 1 {
		t.Errorf("webhook events = %d, slack posts = %d; want 2 and 1 (cap of 2 alerts)", hookHits.Load(), slackHits.Load())
	}
	kept, _ := e.rdb.LRange(ctx, p.inflightKey(), 0, -1).Result()
	if len(kept) != 1 || !strings.Contains(kept[0], "CVE-2") || !strings.Contains(kept[0], `"only":["webhook"]`) {
		t.Fatalf("kept = %v, want only CVE-2 restricted to the webhook", kept)
	}
	if n, _ := e.rdb.LLen(ctx, key).Result(); n != 1 {
		t.Errorf("buffer length = %d, want 1 (over the cap)", n)
	}
	if len(e.scheduled(t)) != 1 {
		t.Errorf("want a follow-up flush for the capped alert, got %v", e.scheduled(t))
	}

	// The retry resends only the failed webhook event, not the Slack digest.
	mock.ExpectQuery("SELECT id, user_id, COALESCE\\(keyword").WithArgs(7, 1).
		WillReturnRows(pgxmock.NewRows(bufferSubCols).AddRow(7, 1, "", hook.URL, slack.URL, "", false, true, true, false, false))
	expectUserEmail(mock, 1)
	_ = w.processUserBuffer(ctx, p, p.inflightKey())
	if hookHits.Load() != 3 || slackHits.Load() != 1 {
		t.Errorf("after retry: webhook events = %d, slack posts = %d; want 3 and 1", hookHits.Load(), slackHits.Load())
	}
}

// A digest goes to the address the account has now, not to the one it had when the
// alert was buffered, and nowhere once the account is deleted.
func TestProcessUserBuffer_UsesCurrentAddress(t *testing.T) {
	useFixedClock(t)
	ctx := context.Background()
	p := flushPayload{UserID: 1, Mode: "daily", WindowEnd: 1}
	for name, tt := range map[string]struct {
		rows   *pgxmock.Rows
		wantTo string
	}{
		"changed": {pgxmock.NewRows([]string{"email"}).AddRow("new@example.com"), "new@example.com"},
		"deleted": {pgxmock.NewRows([]string{"email"}), ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newBufferEnv(t)
			mock, _ := pgxmock.NewPool()
			defer mock.Close()
			mailer := &EmailSenderMock{}
			w := &Worker{Pool: mock, Redis: e.rdb, Mailer: mailer}
			// An entry of an older version, which still stored the address.
			e.rdb.RPush(ctx, bufferKey(1, "daily"), mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-1"}, "email": "old@example.com"}))
			mock.ExpectQuery("SELECT email FROM users WHERE id =").WithArgs(1).WillReturnRows(tt.rows)
			if err := w.processUserBuffer(ctx, p, p.inflightKey()); err != nil {
				t.Fatal(err)
			}
			if mailer.LastTo != tt.wantTo {
				t.Errorf("digest went to %q, want %q", mailer.LastTo, tt.wantTo)
			}
			if n, _ := e.rdb.Exists(ctx, p.inflightKey(), bufferKey(1, "daily")).Result(); n != 0 {
				t.Error("the batch should be gone")
			}
		})
	}
}

func TestHandleFlushAlertBufferTask_InvalidPayload(t *testing.T) {
	err := (&Worker{}).handleFlushAlertBufferTask(context.Background(), asynq.NewTask(flushAlertBufferTask, []byte("{")))
	if !errors.Is(err, asynq.SkipRetry) {
		t.Fatalf("err = %v, want SkipRetry", err)
	}
}

// Tasks scheduled before the split carry only user_id and drain the legacy key.
func TestHandleFlushAlertBufferTask_LegacyPayload(t *testing.T) {
	e := newBufferEnv(t)
	mailer := &EmailSenderMock{}
	mock, _ := pgxmock.NewPool()
	defer mock.Close()
	w := &Worker{Pool: mock, Redis: e.rdb, Mailer: mailer}
	e.rdb.RPush(context.Background(), "alert_buffer:3", mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-OLD"}, "email": "u@example.com"}))

	expectUserEmail(mock, 3)
	if err := w.handleFlushAlertBufferTask(context.Background(), asynq.NewTask(flushAlertBufferTask, []byte(`{"user_id":3}`))); err != nil {
		t.Fatal(err)
	}
	if mailer.Count != 1 || !strings.Contains(mailer.LastSubject, "CVE-OLD") {
		t.Errorf("legacy buffer not delivered: %d mails", mailer.Count)
	}
}

func TestRestrictChannels_KeepsDisabledChannelsOff(t *testing.T) {
	sub := models.UserSubscription{EnableEmail: true, EnableSlack: false}
	got := restrictChannels(sub, []string{"email", "slack"})
	if !got.EnableEmail || got.EnableSlack {
		t.Fatalf("got email=%v slack=%v, want email on and the disabled slack off", got.EnableEmail, got.EnableSlack)
	}
}

// A flush archived after its last retry still holds the window's task id; a new
// schedule for that window must run it again instead of treating it as pending.
func TestScheduleBufferFlush_RunsArchivedTask(t *testing.T) {
	fixed := useFixedClock(t)
	e := newBufferEnv(t)
	w := &Worker{Redis: e.rdb, AsynqClient: e.client}
	ctx := context.Background()
	at := fixed.Add(time.Hour)
	p := flushPayload{UserID: 1, Mode: "hourly", WindowEnd: at.Unix()}

	if err := w.scheduleBufferFlush(ctx, p, at); err != nil {
		t.Fatal(err)
	}
	if err := e.inspector.ArchiveTask("default", p.taskID()); err != nil {
		t.Fatal(err)
	}
	if err := w.scheduleBufferFlush(ctx, p, at); err != nil {
		t.Fatal(err)
	}
	info, err := e.inspector.GetTaskInfo("default", p.taskID())
	if err != nil {
		t.Fatal(err)
	}
	if info.State != asynq.TaskStatePending {
		t.Fatalf("task state = %v, want pending", info.State)
	}
}
