package worker

import (
	"context"
	"cve-tracker/internal/db"
	"cve-tracker/internal/models"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v5"
	"github.com/redis/go-redis/v9"
)

func TestWorker_matchCVE(t *testing.T) {
	cve := &models.CVE{
		CVEID:       "CVE-123",
		Description: "A test vulnerability",
		CVSSScore:   5.0,
	}

	tests := []struct {
		name string
		sub  models.UserSubscription
		want bool
	}{
		{"match_keyword", models.UserSubscription{Keyword: "test"}, true},
		{"no_match_keyword", models.UserSubscription{Keyword: "foo"}, false},
		{"match_severity", models.UserSubscription{MinSeverity: 4.0}, true},
		{"no_match_severity", models.UserSubscription{MinSeverity: 6.0}, false},
		{"complex_filter", models.UserSubscription{FilterLogic: "regex: test"}, true},
		{"complex_filter_false", models.UserSubscription{FilterLogic: "regex: foo"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matchCVE(cve, tt.sub); got != tt.want {
				t.Errorf("matchCVE() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWorkerAlert_EvaluateSubscriptions(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	mr, err := db.SetupTestRedis()
	if err != nil {
		t.Fatalf("failed to setup redis: %v", err)
	}
	defer mr.Close()

	ctx := context.Background()
	w := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, http.DefaultClient)

	t.Run("AssetMatch_Regex", func(t *testing.T) {
		cve := &models.CVE{
			ID:          1,
			CVEID:       "CVE-ASSET",
			Description: "Vulnerability in WordPress Plugin",
			CVSSScore:   8.0,
		}

		expectCVEReload(mock, cve)
		mock.ExpectQuery("SELECT user_id FROM alert_history WHERE cve_id =").
			WithArgs(cve.ID).
			WillReturnRows(pgxmock.NewRows([]string{"user_id"}))
		mock.ExpectQuery("SELECT s.id, s.user_id").
			WithArgs(cve.CVSSScore, cve.Description).
			WillReturnRows(pgxmock.NewRows([]string{"id", "user_id", "keyword", "min_severity", "webhook_url", "enable_email", "enable_webhook", "filter_logic", "email"}))
		mock.ExpectQuery("SELECT ak.keyword, a.user_id").
			WithArgs(cve.Description).
			WillReturnRows(pgxmock.NewRows([]string{"keyword", "user_id", "email", "name"}).
				AddRow("wordpress", 1, "user@example.com", "My Site"))

		expectClaim(mock, 1, 1, 10)
		// Asset alerts carry the real user id into the delivery log (was 0).
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(1, 0, 1, "email", "success", "").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		expectSent(mock, 10)

		if err := w.evaluateSubscriptions(ctx, cve); err != nil {
			t.Fatalf("evaluateSubscriptions: %v", err)
		}

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	t.Run("FilterLogic_Complex", func(t *testing.T) {
		cve := &models.CVE{
			ID:             1,
			CVEID:          "CVE-COMPLEX",
			Description:    "Serious exploit in software",
			CVSSScore:      9.8,
			EPSSScore:      0.5,
			CISAKEV:        true,
			GitHubPoCCount: 10,
		}

		testCases := []struct {
			logic string
			want  bool
		}{
			{"epss > 0.1", true},
			{"epss > 0.6", false},
			{"cisa = true", true},
			{"buzz >= 5", true},
			{"regex: exploit", true},
			{"regex: unknown", false},
			// Less-than / less-than-or-equal operators (previously silently ignored).
			{"epss < 0.6", true},
			{"epss < 0.4", false},
			{"epss <= 0.5", true},
			{"buzz < 10", false},
			{"buzz <= 10", true},
			// Equality / inequality operators.
			{"epss == 0.5", true},
			{"epss != 0.5", false},
			{"cisa != true", false},
			{"cisa = false", false},
			// severity / cvss variable (documented in the README but previously unhandled).
			{"severity > 9", true},
			{"severity < 9", false},
			{"cvss >= 9.8", true},
			// AND combinations.
			{"cisa = true && epss > 0.1", true},
			{"cisa = true && epss > 0.9", false},
			// OR combinations (previously treated as AND).
			{"epss > 0.9 || cisa = true", true},
			{"epss > 0.9 || buzz > 100", false},
			// AND binds tighter than OR: (severity > 100 && cisa = true) || buzz >= 5.
			{"severity > 100 && cisa = true || buzz >= 5", true},
			// Malformed / unknown terms fail closed.
			{"epss >", false},
			{"unknownvar > 1", false},
			{"epss !! 0.5", false},
		}

		for _, tc := range testCases {
			if got := evaluateComplexFilter(tc.logic, cve); got != tc.want {
				t.Errorf("evaluateComplexFilter(%q) = %v, want %v", tc.logic, got, tc.want)
			}
		}
	})
}

func TestValidateComplexFilter(t *testing.T) {
	cases := []struct {
		logic   string
		wantErr bool
	}{
		{"", false},
		{"epss > 0.1", false},
		{"epss <= 0.5", false},
		{"cisa = true && severity >= 9", false},
		{"epss > 0.1 || buzz < 5", false},
		{"regex: openssl", false},
		{"epss >", true},                // truncated term
		{"unknownvar > 1", true},        // unknown variable
		{"epss !! 0.5", true},           // bad operator
		{"epss > 0.1 &&", true},         // dangling operator
		{"&& epss > 0.1", true},         // leading operator
		{"epss > 0.1 epss > 0.2", true}, // missing connective
		{"epss > notanumber", true},     // non-numeric value
	}
	for _, c := range cases {
		err := ValidateComplexFilter(c.logic)
		if (err != nil) != c.wantErr {
			t.Errorf("ValidateComplexFilter(%q) error = %v, wantErr %v", c.logic, err, c.wantErr)
		}
	}
}

func TestWorkerAlert_SendAlert(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("SetupTestDB: %v", err)
	}
	defer mock.Close()
	_, err = db.SetupTestRedis()
	if err != nil {
		t.Fatalf("SetupTestRedis: %v", err)
	}

	t.Run("Webhook_Detailed", func(t *testing.T) {
		tests := []struct {
			name       string
			statusCode int
			shouldPass bool
		}{
			{"Webhook_200", 200, true},
			{"Webhook_400", 400, false},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tt.statusCode)
				}))
				defer ts.Close()
				t.Setenv("TEST_MODE", "1")

				httpClient := &MockHTTPClient{
					DoFunc: func(req *http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: tt.statusCode,
							Body:       io.NopCloser(strings.NewReader("")),
						}, nil
					},
				}

				w := &Worker{
					WebhookSecret: "test_signing_key_123",
					Pool:          mock,
					Redis:         db.RedisClient,
					Mailer:        &EmailSenderMock{},
					HTTP:          httpClient,
				}

				sub := models.UserSubscription{
					EnableWebhook: true,
					WebhookURL:    ts.URL,
				}
				cve := &models.CVE{CVEID: "CVE-2023-0001", CVSSScore: 9.5}

				success := w.sendAlert(context.Background(), sub, cve, "user@example.com", "Asset1")
				if success != tt.shouldPass {
					t.Errorf("expected success %v, got %v", tt.shouldPass, success)
				}
			})
		}
	})

	t.Run("Email_FullCoverage", func(t *testing.T) {
		mailer := &EmailSenderMock{}
		w := &Worker{
			WebhookSecret: "test_signing_key_123", Pool: mock, Redis: db.RedisClient, Mailer: mailer, HTTP: http.DefaultClient}

		t.Setenv("BASE_URL", "https://vulfixx.io")

		cve := &models.CVE{CVEID: "CVE-CRIT", CVSSScore: 10.0, CISAKEV: true}
		sub := models.UserSubscription{EnableEmail: true}

		w.sendAlert(context.Background(), sub, cve, "user@example.com", "Asset")

		if mailer.Count != 1 {
			t.Errorf("expected 1 email sent, got %d", mailer.Count)
		}
		if !strings.Contains(mailer.LastSubject, "CVE-CRIT") {
			t.Errorf("subject should contain CVE ID")
		}
		if mailer.LastTo != "user@example.com" {
			t.Errorf("wrong recipient: %s", mailer.LastTo)
		}
	})
}

func TestWorkerAlert_ProcessUserBuffer(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("failed to start miniredis: %v", err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = rdb.Close() }()

	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()

	w := &Worker{
		WebhookSecret: "test_signing_key_123",
		Pool:          mock,
		Redis:         rdb,
		Mailer:        &EmailSenderMock{},
		HTTP:          http.DefaultClient,
	}

	userID := 1
	key := fmt.Sprintf("alert_buffer:%d", userID)

	t.Run("MultipleItems_Digest", func(t *testing.T) {
		cve1 := models.CVE{CVEID: "CVE-2023-0001", CVSSScore: 8.0}
		cve2 := models.CVE{CVEID: "CVE-2023-0002", CVSSScore: 7.0}
		sub := models.UserSubscription{EnableEmail: true}

		data1, _ := json.Marshal(map[string]interface{}{"cve": cve1, "email": "user@example.com", "asset_name": "A1", "sub": sub})
		data2, _ := json.Marshal(map[string]interface{}{"cve": cve2, "email": "user@example.com", "asset_name": "", "sub": sub})

		rdb.RPush(context.Background(), key, data1, data2)

		if err := w.processUserBuffer(context.Background(), flushPayload{UserID: userID, Mode: legacyBufferMode, WindowEnd: 1}, "alert_buffer_inflight:test"); err != nil {
			t.Fatalf("processUserBuffer: %v", err)
		}
		if n := w.Mailer.(*EmailSenderMock).Count; n != 1 {
			t.Errorf("digest emails sent = %d, want 1", n)
		}

		llen, _ := rdb.LLen(context.Background(), key).Result()
		if llen != 0 {
			t.Errorf("expected buffer to be empty, got %d", llen)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})
	t.Run("JSON_Marshal_Error", func(t *testing.T) {
		// Placeholder for testing marshaling errors if data becomes complex
	})

	t.Run("Redis_RPush_Error", func(t *testing.T) {
		mr2, err := miniredis.Run()
		if err != nil {
			t.Fatalf("failed to start miniredis: %v", err)
		}
		rdb2 := redis.NewClient(&redis.Options{Addr: mr2.Addr()})
		mr2.Close() // Force connection error

		w2 := &Worker{Redis: rdb2}
		cve := &models.CVE{CVSSScore: 7.0}
		sub := models.UserSubscription{}

		success := w2.bufferAlert(context.Background(), 1, cve, sub, "user@example.com", "Asset")
		if success {
			t.Errorf("expected bufferAlert to fail for redis error")
		}
	})
}

func TestWorker_notifyIfNewWithCache(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()

	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("failed to start miniredis: %v", err)
	}
	defer mr.Close()

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	w := NewWorker(mock, rdb, &EmailSenderMock{}, http.DefaultClient)
	ctx := context.Background()

	userID := 1
	email := "user@example.com"
	assetName := "test-asset"
	sub := models.UserSubscription{ID: 1, UserID: userID}
	floodKey := fmt.Sprintf("flood_protection:%d", userID)
	floodCount := func() int { n, _ := rdb.Get(ctx, floodKey).Int(); return n }

	t.Run("cached_already_notified", func(t *testing.T) {
		cve := &models.CVE{ID: 1, CVEID: "CVE-TEST"}
		got, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, map[int]bool{userID: true})
		if got || err != nil {
			t.Errorf("got (%v, %v), want (false, nil)", got, err)
		}
	})

	t.Run("already_claimed_does_not_send", func(t *testing.T) {
		rdb.Set(ctx, floodKey, 0, 0)
		cve := &models.CVE{ID: 2, CVEID: "CVE-TEST-2"}
		mock.ExpectQuery("INSERT INTO alert_history").WithArgs(userID, cve.ID).WillReturnRows(pgxmock.NewRows([]string{"id"}))
		expectClaimStatus(mock, userID, cve.ID, "sent")

		got, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, nil)
		if got || err != nil {
			t.Errorf("got (%v, %v), want (false, nil)", got, err)
		}
		if n := floodCount(); n != 0 {
			t.Errorf("flood count = %d, want 0", n)
		}
	})

	// A fresh pending claim may belong to a worker that died mid-delivery: return
	// an error so the task retries and takes it over once it is stale.
	t.Run("fresh_pending_claim_is_retried", func(t *testing.T) {
		rdb.Set(ctx, floodKey, 0, 0)
		cve := &models.CVE{ID: 7, CVEID: "CVE-TEST-7"}
		mock.ExpectQuery("INSERT INTO alert_history").WithArgs(userID, cve.ID).WillReturnRows(pgxmock.NewRows([]string{"id"}))
		expectClaimStatus(mock, userID, cve.ID, "pending")

		got, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, nil)
		if got || err == nil {
			t.Errorf("got (%v, %v), want (false, error)", got, err)
		}
		if n := floodCount(); n != 0 {
			t.Errorf("flood count = %d, want 0", n)
		}
	})

	// A stale pending claim is re-claimed by the INSERT (claimAlertSQL) and delivered.
	t.Run("stale_pending_claim_is_delivered", func(t *testing.T) {
		rdb.Set(ctx, floodKey, 0, 0)
		cve := &models.CVE{ID: 8, CVEID: "CVE-TEST-8"}
		sub := sub
		sub.AggregationMode = "instant"
		sub.EnableEmail = true
		mock.ExpectQuery(regexp.QuoteMeta("WHERE alert_history.status = 'pending' AND alert_history.claimed_at < NOW() - INTERVAL '15 minutes'")).
			WithArgs(userID, cve.ID).WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(80))
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(userID, sub.ID, cve.ID, "email", "success", "").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		expectSent(mock, 80)

		got, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, nil)
		if !got || err != nil {
			t.Errorf("got (%v, %v), want (true, nil)", got, err)
		}
	})

	t.Run("flood_protection", func(t *testing.T) {
		cve := &models.CVE{ID: 3, CVEID: "CVE-TEST-3"}
		rdb.Set(ctx, floodKey, 50, 0) // Incr makes it 51
		mock.ExpectQuery("SELECT status FROM alert_history").WithArgs(userID, cve.ID).WillReturnError(pgx.ErrNoRows)

		got, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, nil)
		if got || err != nil {
			t.Errorf("got (%v, %v), want (false, nil)", got, err)
		}
	})

	t.Run("flood_protection_retries_pending_claim", func(t *testing.T) {
		cve := &models.CVE{ID: 30, CVEID: "CVE-TEST-30"}
		rdb.Set(ctx, floodKey, 50, 0)
		mock.ExpectQuery("SELECT status FROM alert_history").WithArgs(userID, cve.ID).
			WillReturnRows(pgxmock.NewRows([]string{"status"}).AddRow("pending"))

		got, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, nil)
		if got || err == nil {
			t.Errorf("got (%v, %v), want (false, error) so the claimed alert is retried", got, err)
		}
	})

	t.Run("flood_protection_returns_claim_read_error", func(t *testing.T) {
		cve := &models.CVE{ID: 31, CVEID: "CVE-TEST-31"}
		rdb.Set(ctx, floodKey, 50, 0)
		mock.ExpectQuery("SELECT status FROM alert_history").WithArgs(userID, cve.ID).WillReturnError(errors.New("db down"))

		if got, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, nil); got || err == nil {
			t.Errorf("got (%v, %v), want (false, error) so the task retries", got, err)
		}
	})

	t.Run("claim_error_is_returned", func(t *testing.T) {
		rdb.Set(ctx, floodKey, 0, 0)
		cve := &models.CVE{ID: 4, CVEID: "CVE-TEST-4"}
		mock.ExpectQuery("INSERT INTO alert_history").WithArgs(userID, cve.ID).WillReturnError(fmt.Errorf("db error"))

		got, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, nil)
		if got || err == nil {
			t.Errorf("got (%v, %v), want (false, error)", got, err)
		}
		if n := floodCount(); n != 0 {
			t.Errorf("flood count = %d, want 0", n)
		}
	})

	t.Run("success_path", func(t *testing.T) {
		cve := &models.CVE{ID: 5, CVEID: "CVE-TEST-5"}
		sub := sub
		sub.AggregationMode = "instant"
		sub.EnableEmail = true

		expectClaim(mock, userID, cve.ID, 50)
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(userID, sub.ID, cve.ID, "email", "success", "").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		expectSent(mock, 50)

		got, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, nil)
		if !got || err != nil {
			t.Errorf("got (%v, %v), want (true, nil)", got, err)
		}
	})

	t.Run("delivery_failure_releases_claim", func(t *testing.T) {
		rdb.Set(ctx, floodKey, 0, 0)
		failing := NewWorker(mock, rdb, &EmailSenderMockBlacklist{Err: fmt.Errorf("smtp down")}, http.DefaultClient)
		cve := &models.CVE{ID: 6, CVEID: "CVE-TEST-6"}
		sub := sub
		sub.AggregationMode = "instant"
		sub.EnableEmail = true

		expectClaim(mock, userID, cve.ID, 60)
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(userID, sub.ID, cve.ID, "email", "failure", "").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		mock.ExpectExec("DELETE FROM alert_history WHERE id").WithArgs(60).WillReturnResult(pgxmock.NewResult("DELETE", 1))

		got, err := failing.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, nil)
		if got || err == nil {
			t.Errorf("got (%v, %v), want (false, error)", got, err)
		}
		if n := floodCount(); n != 0 {
			t.Errorf("flood count = %d, want 0", n)
		}
	})

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled expectations: %s", err)
	}
}

// expectCVEReload expects the CVE reload at the start of evaluateSubscriptions.
func expectCVEReload(mock pgxmock.PgxCommonIface, cve *models.CVE) {
	mock.ExpectQuery("SELECT cve_id, COALESCE\\(description").WithArgs(cve.ID).WillReturnRows(
		pgxmock.NewRows([]string{"cve_id", "description", "cvss_score", "vector_string", "cisa_kev", "epss_score", "cwe_id", "github_poc_count", "published_date", "references"}).
			AddRow(cve.CVEID, cve.Description, cve.CVSSScore, "", cve.CISAKEV, cve.EPSSScore, "", cve.GitHubPoCCount, time.Now(), []string{}))
}

// expectClaim expects a successful claim-first alert_history insert.
func expectClaim(mock pgxmock.PgxCommonIface, userID, cveID, claimID int) {
	mock.ExpectQuery("INSERT INTO alert_history").WithArgs(userID, cveID).WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(claimID))
}

// expectClaimStatus expects the status read after a claim conflict.
func expectClaimStatus(mock pgxmock.PgxCommonIface, userID, cveID int, status string) {
	mock.ExpectQuery("SELECT status FROM alert_history").WithArgs(userID, cveID).WillReturnRows(pgxmock.NewRows([]string{"status"}).AddRow(status))
}

// expectSent expects the claim to be marked sent after a delivery or buffering.
func expectSent(mock pgxmock.PgxCommonIface, claimID int) {
	mock.ExpectExec("UPDATE alert_history SET status = .sent.").WithArgs(claimID).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
}

// TestEvaluateSubscriptions_ClaimFirst covers findings fixed together: filters
// see DB values (not the NVD payload), a history error is returned instead of
// panicking, an existing claim suppresses a second send, and a failed delivery
// is returned so the task retries.
func TestEvaluateSubscriptions_ClaimFirst(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	ctx := context.Background()

	subCols := []string{"id", "user_id", "keyword", "min_severity", "webhook_url", "slack_webhook_url", "teams_webhook_url",
		"enable_email", "enable_webhook", "enable_slack", "enable_teams", "enable_browser_push", "filter_logic", "aggregation_mode", "email"}
	subRow := func(filter string) *pgxmock.Rows {
		return pgxmock.NewRows(subCols).AddRow(7, 3, "", 0.0, "", "", "", true, false, false, false, false, filter, "instant", "u@example.com")
	}
	noAssets := func(m pgxmock.PgxPoolIface) {
		m.ExpectQuery("SELECT ak.keyword, a.user_id").WithArgs(pgxmock.AnyArg()).WillReturnRows(pgxmock.NewRows([]string{"keyword", "user_id", "email", "name"}))
	}
	// The payload is what NVD sync enqueues: no KEV flag.
	payload := &models.CVE{ID: 42, CVEID: "CVE-2026-0042", Description: "Remote flaw", CVSSScore: 8.1}
	inDB := *payload
	inDB.CISAKEV = true

	t.Run("filter_uses_db_values", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		mailer := &EmailSenderMock{}
		w := NewWorker(mock, rdb, mailer, http.DefaultClient)

		expectCVEReload(mock, &inDB)
		mock.ExpectQuery("SELECT user_id FROM alert_history").WithArgs(42).WillReturnRows(pgxmock.NewRows([]string{"user_id"}))
		mock.ExpectQuery("SELECT s.id, s.user_id").WithArgs(8.1, "Remote flaw").WillReturnRows(subRow("cisa = true"))
		expectClaim(mock, 3, 42, 1)
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(3, 7, 42, "email", "success", "").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		expectSent(mock, 1)
		noAssets(mock)

		if err := w.evaluateSubscriptions(ctx, payload); err != nil {
			t.Fatalf("evaluateSubscriptions: %v", err)
		}
		if mailer.Count != 1 {
			t.Errorf("emails sent = %d, want 1", mailer.Count)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
	})

	t.Run("history_error_is_returned", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		w := NewWorker(mock, rdb, &EmailSenderMock{}, http.DefaultClient)

		expectCVEReload(mock, &inDB)
		errDBDown := errors.New("db down")
		mock.ExpectQuery("SELECT user_id FROM alert_history").WithArgs(42).WillReturnError(errDBDown)

		if err := w.evaluateSubscriptions(ctx, payload); !errors.Is(err, errDBDown) {
			t.Fatalf("err = %v, want it to wrap %v", err, errDBDown)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
	})

	t.Run("existing_claim_does_not_send", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		mailer := &EmailSenderMock{}
		w := NewWorker(mock, rdb, mailer, http.DefaultClient)

		// A concurrent task claimed the user after this one read the history.
		expectCVEReload(mock, &inDB)
		mock.ExpectQuery("SELECT user_id FROM alert_history").WithArgs(42).WillReturnRows(pgxmock.NewRows([]string{"user_id"}))
		mock.ExpectQuery("SELECT s.id, s.user_id").WithArgs(8.1, "Remote flaw").WillReturnRows(subRow(""))
		mock.ExpectQuery("INSERT INTO alert_history").WithArgs(3, 42).WillReturnRows(pgxmock.NewRows([]string{"id"}))
		expectClaimStatus(mock, 3, 42, "sent")
		noAssets(mock)

		if err := w.evaluateSubscriptions(ctx, payload); err != nil {
			t.Fatalf("evaluateSubscriptions: %v", err)
		}
		if mailer.Count != 0 {
			t.Errorf("emails sent = %d, want 0", mailer.Count)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
	})

	t.Run("delivery_failure_is_returned", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		w := NewWorker(mock, rdb, &EmailSenderMockBlacklist{Err: fmt.Errorf("smtp down")}, http.DefaultClient)

		expectCVEReload(mock, &inDB)
		mock.ExpectQuery("SELECT user_id FROM alert_history").WithArgs(42).WillReturnRows(pgxmock.NewRows([]string{"user_id"}))
		mock.ExpectQuery("SELECT s.id, s.user_id").WithArgs(8.1, "Remote flaw").WillReturnRows(subRow(""))
		expectClaim(mock, 3, 42, 9)
		mock.ExpectExec("INSERT INTO notification_delivery_logs").WithArgs(3, 7, 42, "email", "failure", "").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		mock.ExpectExec("DELETE FROM alert_history WHERE id").WithArgs(9).WillReturnResult(pgxmock.NewResult("DELETE", 1))
		noAssets(mock)

		task := asynq.NewTask("task:cve_alert", mustJSON(t, payload))
		if err := w.handleCVEAlertTask(ctx, task); err == nil {
			t.Fatal("expected handler to return the delivery error so asynq retries")
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
	})
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeywordRegex_NonWordEdges(t *testing.T) {
	cases := []struct {
		keyword, text string
		want          bool
	}{
		{"C++", "A flaw in the C++ runtime library", true},
		{".NET", "Affects .NET Framework 4.8", true},
		{"node.js", "Node.js before 20.1 is affected", true},
		{"test", "A testing framework flaw", false},
		{"test", "A test flaw", true},
	}
	for _, c := range cases {
		if got := getKeywordRegex(c.keyword).MatchString(c.text); got != c.want {
			t.Errorf("getKeywordRegex(%q).MatchString(%q) = %v, want %v", c.keyword, c.text, got, c.want)
		}
	}
}

func TestComplexFilter_RegexKeepsOriginalPattern(t *testing.T) {
	cve := &models.CVE{Description: "Apache HTTP Server", CVSSScore: 9.8, CISAKEV: true}
	digits := &models.CVE{Description: "12345"}
	cases := []struct {
		logic string
		cve   *models.CVE
		want  bool
	}{
		{"regex: Apache", cve, true},
		{"regex: apache http", cve, true},
		{"REGEX: Apache", cve, true},
		{"CISA = TRUE && regex: Server$", cve, true},
		// \D must keep its meaning (non-digit); lowercasing turned it into \d.
		{`regex: \D`, digits, false},
		{`regex: ^\d+$`, digits, true},
	}
	for _, c := range cases {
		if got := evaluateComplexFilter(c.logic, c.cve); got != c.want {
			t.Errorf("evaluateComplexFilter(%q) = %v, want %v", c.logic, got, c.want)
		}
		if err := ValidateComplexFilter(c.logic); err != nil {
			t.Errorf("ValidateComplexFilter(%q) = %v, want nil", c.logic, err)
		}
	}
}
