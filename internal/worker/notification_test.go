package worker

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"cve-tracker/internal/models"
	"cve-tracker/internal/security"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/pashagolub/pgxmock/v6"
	"github.com/redis/go-redis/v9"
)

func TestWorker_FloodProtection(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("failed to start miniredis: %v", err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()

	w := &Worker{Pool: mock, Redis: rdb, HTTP: http.DefaultClient, AsynqClient: newTestAsynqClient(t, mr.Addr())}
	ctx := context.Background()
	userID := 1
	cve := &models.CVE{ID: 1, CVEID: "CVE-2024-0001", CVSSScore: 7.0}
	sub := models.UserSubscription{UserID: userID, AggregationMode: "hourly"}

	expectClaim(mock, userID, cve.ID, 1)
	expectSent(mock, 1)

	// 1. First alert should pass
	if ok, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, "test@example.com", "", nil); !ok || err != nil {
		t.Errorf("First alert should have passed flood protection: %v", err)
	}

	// 2. Flood it
	floodKey := fmt.Sprintf("flood_protection:%d", userID)
	rdb.Set(ctx, floodKey, 50, 0)
	third := &models.CVE{ID: 3, CVEID: "CVE-2024-0003", CVSSScore: 7.0}
	expectClaim(mock, userID, third.ID, 3)
	expectSent(mock, 3)
	if ok, err := w.notifyIfNewWithCache(ctx, userID, third, sub, "test@example.com", "", nil); !ok || err != nil {
		t.Errorf("hourly alert past the cap = (%v, %v), want (true, nil)", ok, err)
	}

	// Hourly digests are not counted against the instant-alert cap.
	if n, _ := rdb.Get(ctx, floodKey).Int(); n != 50 {
		t.Errorf("flood counter = %d after a digest alert, want 50", n)
	}

	// Past the cap an instant alert is claimed and moved into the daily digest
	// instead of being dropped.
	instant := models.UserSubscription{UserID: userID, AggregationMode: "instant"}
	other := &models.CVE{ID: 2, CVEID: "CVE-2024-0002", CVSSScore: 7.0, OSINTData: models.JSONBMap{}}
	expectClaim(mock, userID, other.ID, 2)
	expectSent(mock, 2)
	if ok, err := w.notifyIfNewWithCache(ctx, userID, other, instant, "test@example.com", "", nil); !ok || err != nil {
		t.Errorf("notify = (%v, %v), want (true, nil): buffered into the daily digest", ok, err)
	}
	if n, _ := rdb.Get(ctx, floodKey).Int(); n != 51 {
		t.Errorf("flood counter = %d, want 51", n)
	}
	if n, _ := rdb.LLen(ctx, bufferKey(userID, "daily")).Result(); n != 1 {
		t.Errorf("daily buffer holds %d alerts, want 1", n)
	}

	// Critical CVEs are deferred too once the cap is reached.
	critical := &models.CVE{ID: 4, CVEID: "CVE-2024-0004", CVSSScore: 9.8, OSINTData: models.JSONBMap{}}
	expectClaim(mock, userID, critical.ID, 4)
	expectSent(mock, 4)
	if ok, err := w.notifyIfNewWithCache(ctx, userID, critical, instant, "test@example.com", "", nil); !ok || err != nil {
		t.Errorf("critical notify = (%v, %v), want (true, nil)", ok, err)
	}
	if n, _ := rdb.LLen(ctx, bufferKey(userID, "daily")).Result(); n != 2 {
		t.Errorf("daily buffer holds %d alerts, want 2: the critical alert must be deferred", n)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestWorker_AggregationLogic(t *testing.T) {
	mr, _ := miniredis.Run()
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	mock, _ := pgxmock.NewPool()
	defer mock.Close()

	w := &Worker{Pool: mock, Redis: rdb, HTTP: http.DefaultClient, AsynqClient: newTestAsynqClient(t, mr.Addr())}
	ctx := context.Background()

	cve := &models.CVE{CVEID: "CVE-MEDIUM", CVSSScore: 5.0}
	sub := models.UserSubscription{AggregationMode: "hourly"}

	// Hourly should buffer
	w.bufferAlert(ctx, 1, cve, sub, "test@example.com", "Asset1")

	llen, _ := rdb.LLen(ctx, "alert_buffer:1:hourly").Result()
	if llen != 1 {
		t.Errorf("Expected 1 alert in buffer for hourly mode, got %d", llen)
	}

	// Critical should bypass buffer
	cveCritical := &models.CVE{CVEID: "CVE-CRIT", CVSSScore: 9.5}
	// We need a mock for sendAlert or just verify it doesn't land in Redis
	w.bufferAlert(ctx, 1, cveCritical, sub, "test@example.com", "Asset1")

	llen, _ = rdb.LLen(ctx, "alert_buffer:1:hourly").Result()
	if llen != 1 {
		t.Errorf("Critical alert should have bypassed buffer, but LLEN is %d", llen)
	}
}

func TestWorker_DeliveryLogging(t *testing.T) {
	mock, _ := pgxmock.NewPool()
	defer mock.Close()

	w := &Worker{Pool: mock}

	mock.ExpectExec("INSERT INTO notification_delivery_logs").
		WithArgs(1, 2, 3, "slack", "success", "").
		WillReturnResult(pgxmock.NewResult("INSERT", 1))

	w.logDelivery(1, 2, 3, "slack", true, "")

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("Delivery logging failed expectations: %v", err)
	}
}

func TestWorker_SlackTeamsDelivery(t *testing.T) {
	t.Setenv("TEST_MODE", "1")
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	w := &Worker{webhookTransport: ts.Client().Transport, WebhookSecret: "test_signing_key_123"}
	cve := &models.CVE{CVEID: "CVE-2024-TEST", CVSSScore: 8.0, Description: "Test desc"}

	success, err := w.sendSlackAlert(context.Background(), ts.URL, cve, "Asset1", "#ff0000", "token", "http://localhost")
	if !success || err != "" {
		t.Errorf("Slack delivery failed: %s", err)
	}

	success, err = w.sendTeamsAlert(context.Background(), ts.URL, cve, "Asset1", "#ff0000", "token", "http://localhost")
	if !success || err != "" {
		t.Errorf("Teams delivery failed: %s", err)
	}
}

func TestWorker_SignedWebhookDelivery(t *testing.T) {
	t.Setenv("TEST_MODE", "1")
	t.Setenv("WEBHOOK_SECRET", "test_signing_key_123")

	var receivedSignature, receivedTimestamp string
	var receivedPayload []byte

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedSignature = r.Header.Get("X-Vulfixx-Signature")
		receivedTimestamp = r.Header.Get("X-Vulfixx-Timestamp")

		var err error
		receivedPayload, err = io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	w := &Worker{webhookTransport: ts.Client().Transport, WebhookSecret: "test_signing_key_123"}
	cve := &models.CVE{CVEID: "CVE-2024-TEST", CVSSScore: 8.0, Description: "Test desc"}

	success, errStr := w.sendGenericWebhook(context.Background(), 7, ts.URL, cve, "Asset1", "test@example.com")
	if !success {
		t.Fatalf("Signed webhook delivery failed: %s", errStr)
	}

	if receivedSignature == "" {
		t.Errorf("Expected X-Vulfixx-Signature header to be set")
	}
	if receivedTimestamp == "" {
		t.Errorf("Expected X-Vulfixx-Timestamp header to be set")
	}

	// Verify the signature is correct
	mac := hmac.New(sha256.New, []byte(security.WebhookKey("test_signing_key_123", 7)))
	_, _ = mac.Write([]byte(receivedTimestamp + "." + string(receivedPayload)))
	expectedSignature := hex.EncodeToString(mac.Sum(nil))

	if receivedSignature != expectedSignature {
		t.Errorf("Signature mismatch. Got %s, expected %s", receivedSignature, expectedSignature)
	}
}
