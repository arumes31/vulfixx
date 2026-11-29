package worker

import (
	"context"
	"cve-tracker/internal/models"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/hibiken/asynq"
	"github.com/pashagolub/pgxmock/v5"
	"github.com/redis/go-redis/v9"
)

func TestBufferAlert_SchedulesPersistedFlushWithoutSecrets(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	opt := asynq.RedisClientOpt{Addr: mr.Addr()}
	client := asynq.NewClient(opt)
	defer client.Close()
	inspector := asynq.NewInspector(opt)
	defer inspector.Close()

	w := &Worker{Redis: rdb, AsynqClient: client}
	ctx := context.Background()
	sub := models.UserSubscription{ID: 7, UserID: 1, AggregationMode: "hourly", EnableSlack: true, SlackWebhookURL: "https://hooks.slack.com/services/T/B/SECRET"}

	for _, id := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		if !w.bufferAlert(ctx, 1, &models.CVE{CVEID: id, CVSSScore: 5}, sub, "u@example.com", "") {
			t.Fatalf("bufferAlert(%s) failed", id)
		}
	}

	blobs, _ := rdb.LRange(ctx, "alert_buffer:1", 0, -1).Result()
	if len(blobs) != 2 {
		t.Fatalf("buffered %d alerts, want 2", len(blobs))
	}
	for _, b := range blobs {
		if strings.Contains(b, "SECRET") || strings.Contains(b, "hooks.slack.com") {
			t.Errorf("buffer entry contains a webhook URL: %s", b)
		}
		if !strings.Contains(b, `"sub_id":7`) {
			t.Errorf("buffer entry lacks sub_id: %s", b)
		}
	}

	// Both alerts share one flush task for the window (TaskID conflict = already scheduled).
	tasks, err := inspector.ListScheduledTasks("default")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 1 || tasks[0].Type != flushAlertBufferTask {
		t.Fatalf("scheduled tasks = %+v, want one %s", tasks, flushAlertBufferTask)
	}
}

func TestScheduleExistingBuffers_RecoversLeftoverEntries(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	opt := asynq.RedisClientOpt{Addr: mr.Addr()}
	client := asynq.NewClient(opt)
	defer client.Close()
	inspector := asynq.NewInspector(opt)
	defer inspector.Close()

	// User 5: old format (embedded sub, timer lost on restart). User 6: current format.
	rdb.RPush(context.Background(), "alert_buffer:5", `{"cve":{"cve_id":"CVE-1"},"sub":{"id":3}}`)
	rdb.RPush(context.Background(), "alert_buffer:6", `{"cve":{"cve_id":"CVE-2"},"sub_id":4}`)
	(&Worker{Redis: rdb, AsynqClient: client}).scheduleExistingBuffers(context.Background())

	tasks, err := inspector.ListScheduledTasks("default")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 2 {
		t.Fatalf("scheduled tasks = %+v, want one flush per user", tasks)
	}
	for _, task := range tasks {
		in := time.Until(task.NextProcessAt)
		switch string(task.Payload) {
		case `{"user_id":5}`:
			if in > 2*time.Minute {
				t.Errorf("old-format buffer flush in %v, want within a minute", in)
			}
		case `{"user_id":6}`:
			if want := time.Now().Truncate(24 * time.Hour).Add(24 * time.Hour); !task.NextProcessAt.Equal(want) {
				t.Errorf("current-format buffer flush at %v, want only the daily backstop at %v", task.NextProcessAt, want)
			}
		default:
			t.Errorf("unexpected task payload %s", task.Payload)
		}
	}
}

func TestProcessUserBuffer_HonoursChannelsAndRequeuesOnFailure(t *testing.T) {
	t.Setenv("TEST_MODE", "1")
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	ctx := context.Background()
	key := "alert_buffer:1"

	var slackHits atomic.Int32
	slack := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slackHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer slack.Close()

	subCols := []string{"id", "user_id", "keyword", "webhook_url", "slack_webhook_url", "teams_webhook_url",
		"enable_email", "enable_webhook", "enable_slack", "enable_teams", "enable_browser_push"}

	t.Run("email_disabled_slack_enabled", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		mock.MatchExpectationsInOrder(false)
		mailer := &EmailSenderMock{}
		w := &Worker{Pool: mock, Redis: rdb, Mailer: mailer}

		// New-format entry, and an old-format entry with an embedded (stale) URL:
		// both are resolved through the subscription row.
		newEntry := mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-1", CVSSScore: 5}, "email": "u@example.com", "sub_id": 7})
		oldEntry := mustJSON(t, map[string]any{"cve": models.CVE{CVEID: "CVE-2", CVSSScore: 6}, "email": "u@example.com",
			"sub": models.UserSubscription{ID: 7, EnableEmail: true, EnableSlack: true, SlackWebhookURL: "https://stale.example.com/x"}})
		rdb.RPush(ctx, key, newEntry, oldEntry)

		// Legacy plaintext slack URL in the DB is used as-is.
		mock.ExpectQuery("SELECT id, user_id, COALESCE\\(keyword").WithArgs(7, 1).
			WillReturnRows(pgxmock.NewRows(subCols).AddRow(7, 1, "", "", slack.URL, "", false, false, true, false, false))
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(1, 7, 0, "slack", "success", "").
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		if err := w.processUserBuffer(ctx, 1); err != nil {
			t.Fatalf("processUserBuffer: %v", err)
		}
		if mailer.Count != 0 {
			t.Errorf("emails sent = %d, want 0 (email disabled)", mailer.Count)
		}
		if slackHits.Load() != 1 {
			t.Errorf("slack posts = %d, want 1", slackHits.Load())
		}
		if n, _ := rdb.LLen(ctx, key).Result(); n != 0 {
			t.Errorf("buffer length = %d, want 0", n)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
	})

	t.Run("smtp_failure_requeues", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		w := &Worker{Pool: mock, Redis: rdb, Mailer: &EmailSenderMockBlacklist{Err: errors.New("smtp down")}}

		for i := 1; i <= 2; i++ {
			rdb.RPush(ctx, key, mustJSON(t, map[string]any{"cve": models.CVE{CVEID: fmt.Sprintf("CVE-%d", i)}, "email": "u@example.com", "asset_name": "web"}))
		}
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(1, 0, 0, "email", "failure", "smtp down").
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		if err := w.processUserBuffer(ctx, 1); err == nil {
			t.Fatal("expected an error so the flush is retried")
		}
		if n, _ := rdb.LLen(ctx, key).Result(); n != 2 {
			t.Errorf("buffer length = %d, want 2 (alerts pushed back)", n)
		}
		rdb.Del(ctx, key)
	})
}

func TestHandleFlushAlertBufferTask_InvalidPayload(t *testing.T) {
	err := (&Worker{}).handleFlushAlertBufferTask(context.Background(), asynq.NewTask(flushAlertBufferTask, []byte("{")))
	if !errors.Is(err, asynq.SkipRetry) {
		t.Fatalf("err = %v, want SkipRetry", err)
	}
}
