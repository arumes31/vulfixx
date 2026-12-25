package web

import (
	"context"
	"cve-tracker/internal/db"
	"cve-tracker/internal/models"
	"cve-tracker/internal/security"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v6"
	"github.com/redis/go-redis/v9"
)

func TestRSSFeedHandler(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)

	t.Run("Success", func(t *testing.T) {
		token := "rss-token-123"
		mock.ExpectQuery("SELECT id FROM users WHERE rss_feed_token_hash = \\$1").
			WithArgs(security.HashToken(token)).
			WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(1))

		mock.ExpectQuery("(?is)SELECT DISTINCT c.cve_id, c.description, c.cvss_score, c.published_date").
			WithArgs(1, 0.0, "").
			WillReturnRows(pgxmock.NewRows([]string{"cve_id", "description", "cvss_score", "published_date"}).
				AddRow("CVE-2024-RSS", "RSS Test", 8.0, time.Now()))

		req, _ := http.NewRequest("GET", "/feed?token="+token, nil)
		rr := httptest.NewRecorder()
		app.RSSFeedHandler(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 OK, got %d. Body: %s", rr.Code, rr.Body.String())
		}
		if rr.Header().Get("Content-Type") != "application/rss+xml" {
			t.Errorf("wrong content type")
		}

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	t.Run("InvalidToken", func(t *testing.T) {
		token := "invalid"
		mock.ExpectQuery("SELECT id FROM users WHERE rss_feed_token_hash = \\$1").
			WithArgs(security.HashToken(token)).
			WillReturnError(pgx.ErrNoRows)

		req, _ := http.NewRequest("GET", "/feed?token="+token, nil)
		rr := httptest.NewRecorder()
		app.RSSFeedHandler(rr, req)

		if rr.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 Unauthorized, got %d", rr.Code)
		}

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})
}

func TestHandleAlertAction(t *testing.T) {
	t.Run("Acknowledge", func(t *testing.T) {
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
		app := setupTestApp(t, mock)
		app.Redis = db.RedisClient

		token := strings.Repeat("a", 64)
		data, err := json.Marshal(map[string]interface{}{"user_id": 1, "cve_id": 100, "keyword": "test"})
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		db.RedisClient.Set(context.Background(), "alert_action:"+token, data, time.Hour)
		wrong := httptest.NewRecorder()
		app.HandleAlertAction(wrong, httptest.NewRequest(http.MethodPost, "/alert-action?token="+token+"&action=mute", nil))
		if wrong.Code != http.StatusGone {
			t.Fatalf("legacy acknowledge link accepted for mute: %d", wrong.Code)
		}

		// GET renders confirmation page (legacy query param)
		req := httptest.NewRequest("GET", "/alert-action?token="+token+"&action=acknowledge", nil)
		rr := httptest.NewRecorder()
		app.HandleAlertAction(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 OK, got %d", rr.Code)
		}

		// POST actually writes to DB with status 'in_progress'
		mock.ExpectExec(regexp.QuoteMeta("INSERT INTO user_cve_status")).WithArgs(1, 100).WillReturnResult(pgxmock.NewResult("INSERT", 1))
		mock.ExpectExec(regexp.QuoteMeta("INSERT INTO user_activity_logs")).WithArgs(1, "remediation", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).WillReturnResult(pgxmock.NewResult("INSERT", 1))

		form := url.Values{
			"token":  {token},
			"action": {"acknowledge"},
		}
		reqPost := httptest.NewRequest("POST", "/alert-action", strings.NewReader(form.Encode()))
		reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrPost := httptest.NewRecorder()
		app.HandleAlertAction(rrPost, reqPost)
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
		if rrPost.Code != http.StatusOK {
			t.Errorf("POST expected 200 OK, got %d", rrPost.Code)
		}
		replay := httptest.NewRecorder()
		app.HandleAlertAction(replay, httptest.NewRequest(http.MethodPost, "/alert-action?token="+token+"&action=acknowledge", nil))
		if replay.Code != http.StatusGone {
			t.Fatalf("consumed link replay was not rejected: %d", replay.Code)
		}
	})

	t.Run("DBError", func(t *testing.T) {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatalf("failed to create mock pool: %v", err)
		}
		defer mock.Close()

		oldPool := db.WebPool
		db.WebPool = mock
		defer func() { db.WebPool = oldPool }()

		mr, err := miniredis.Run()
		if err != nil {
			t.Fatalf("failed to start miniredis: %v", err)
		}
		defer mr.Close()
		rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		defer func() { _ = rdb.Close() }()

		app := setupTestApp(t, mock)
		app.Redis = rdb

		userID := 1
		token := strings.Repeat("b", 64)
		action := "acknowledge"

		data := map[string]interface{}{
			"user_id": userID,
			"cve_id":  123,
			"keyword": "test",
		}
		dataJSON, err := json.Marshal(data)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if err := mr.Set("alert_action:"+token, string(dataJSON)); err != nil {
			t.Fatalf("mr.Set: %v", err)
		}

		// POST execution with DB error
		form := url.Values{
			"token":  {token},
			"action": {action},
		}
		reqPost := httptest.NewRequest("POST", "/alert-action", strings.NewReader(form.Encode()))
		reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rrPost := httptest.NewRecorder()

		mock.ExpectExec("INSERT INTO user_cve_status").
			WithArgs(userID, 123).
			WillReturnError(fmt.Errorf("db error"))

		app.HandleAlertAction(rrPost, reqPost)

		if rrPost.Code != http.StatusInternalServerError {
			t.Errorf("expected 500 Internal Server Error, got %d", rrPost.Code)
		}

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})
}

func TestSubscriptionHandlers_Detailed(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	mock.MatchExpectationsInOrder(false)
	app := setupTestApp(t, mock)

	t.Run("SubscriptionsHandler_GET", func(t *testing.T) {
		mock.ExpectQuery("(?is)SELECT us.id, us.keyword, us.min_severity, us.webhook_url,.*FROM user_subscriptions").
			WithArgs(1).
			WillReturnRows(pgxmock.NewRows([]string{"id", "keyword", "min_severity", "webhook_url", "slack_webhook_url", "teams_webhook_url", "enable_email", "enable_webhook", "enable_slack", "enable_teams", "enable_browser_push", "aggregation_mode", "filter_logic", "team_id"}).
				AddRow(1, "test", 5.0, "", "", "", true, true, false, false, false, "instant", "", nil))

		expectBaseQueries(mock, 1)

		req, _ := http.NewRequest("GET", "/subscriptions", nil)
		setSessionUser(t, app, req, 1, false)
		rr := httptest.NewRecorder()
		app.SubscriptionsHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200, got %d. Body: %s", rr.Code, rr.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	t.Run("SubscriptionsHandler_POST_Success", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("failed to setup mock db: %v", err)
		}
		defer mock.Close()
		app := setupTestApp(t, mock)

		form := url.Values{
			"keyword":      {"new-keyword"},
			"min_severity": {"7.5"},
			"enable_email": {"on"},
		}

		mock.ExpectBegin()
		mock.ExpectQuery("SELECT max_subscriptions FROM users WHERE id = \\$1 FOR UPDATE").WithArgs(1).WillReturnRows(pgxmock.NewRows([]string{"max_subscriptions"}).AddRow(5))
		mock.ExpectQuery("SELECT COUNT\\(\\*\\) FROM user_subscriptions WHERE user_id = \\$1").WithArgs(1).WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(1))
		mock.ExpectExec("INSERT INTO user_subscriptions").WithArgs(1, "new-keyword", 7.5, "", "", "", true, false, false, false, false, "instant", "").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		mock.ExpectCommit()

		mock.ExpectExec("INSERT INTO user_activity_logs").WithArgs(1, "subscription_added", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).WillReturnResult(pgxmock.NewResult("INSERT", 1))

		req, _ := http.NewRequest("POST", "/subscriptions", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Requested-With", "XMLHttpRequest") // Make it AJAX
		setSessionUser(t, app, req, 1, false)
		rr := httptest.NewRecorder()
		app.SubscriptionsHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 OK (AJAX success), got %d. Body: %s", rr.Code, rr.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	// Regression: Slack/Teams webhook URLs must be encrypted at rest so the worker
	// (which calls models.DecryptWebhook on read) can recover them. Previously they
	// were stored as plaintext, so decryption failed and Slack/Teams alerts silently
	// never fired.
	t.Run("SubscriptionsHandler_POST_EncryptsSlackWebhook", func(t *testing.T) {
		t.Setenv("SESSION_KEY", "THIS_IS_A_MOCK_SESSION_KEY_32_BY")
		t.Setenv("ENCRYPTION_KEY", "THIS_IS_A_MOCK_ENCRYPTION_KEY_32")
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("failed to setup mock db: %v", err)
		}
		defer mock.Close()
		app := setupTestApp(t, mock)

		stubWebhookDNS(t, "93.184.216.34")
		const slackURL = "https://hooks.slack.com/services/T000/B000/XXXXXXXX"
		form := url.Values{
			"keyword":           {"kw"},
			"min_severity":      {"5"},
			"enable_email":      {"on"},
			"enable_slack":      {"on"},
			"slack_webhook_url": {slackURL},
		}

		mock.ExpectBegin()
		mock.ExpectQuery("SELECT max_subscriptions FROM users WHERE id = \\$1 FOR UPDATE").WithArgs(1).WillReturnRows(pgxmock.NewRows([]string{"max_subscriptions"}).AddRow(5))
		mock.ExpectQuery("SELECT COUNT\\(\\*\\) FROM user_subscriptions WHERE user_id = \\$1").WithArgs(1).WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(1))
		mock.ExpectExec("INSERT INTO user_subscriptions").
			WithArgs(1, "kw", 5.0, "", encryptedWebhookArg{plaintext: slackURL, t: t}, "", true, false, true, false, false, "instant", "").
			WillReturnResult(pgxmock.NewResult("INSERT", 1))
		mock.ExpectCommit()
		mock.ExpectExec("INSERT INTO user_activity_logs").WithArgs(1, "subscription_added", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).WillReturnResult(pgxmock.NewResult("INSERT", 1))

		req, _ := http.NewRequest("POST", "/subscriptions", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		setSessionUser(t, app, req, 1, false)
		rr := httptest.NewRecorder()
		app.SubscriptionsHandler(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 OK, got %d. Body: %s", rr.Code, rr.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	// Complex boolean filters are now wired end-to-end: a malformed filter_logic
	// expression must be rejected before any DB write.
	t.Run("SubscriptionsHandler_POST_RejectsInvalidFilter", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("failed to setup mock db: %v", err)
		}
		defer mock.Close()
		app := setupTestApp(t, mock)

		form := url.Values{
			"keyword":      {"kw"},
			"min_severity": {"5"},
			"enable_email": {"on"},
			"filter_logic": {"epss >"}, // truncated term -> invalid
		}
		// No DB expectations: the handler must reject before touching the database.

		req, _ := http.NewRequest("POST", "/subscriptions", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		setSessionUser(t, app, req, 1, false)
		rr := httptest.NewRecorder()
		app.SubscriptionsHandler(rr, req)

		if !strings.Contains(rr.Body.String(), "Invalid filter logic") {
			t.Errorf("expected invalid filter logic rejection, got body: %s", rr.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unexpected DB calls for invalid filter: %v", err)
		}
	})

	t.Run("DeleteSubscriptionHandler_Success", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("failed to setup mock db: %v", err)
		}
		defer mock.Close()
		app := setupTestApp(t, mock)

		mock.ExpectExec("DELETE FROM user_subscriptions").WithArgs(1, 1).WillReturnResult(pgxmock.NewResult("DELETE", 1))
		mock.ExpectExec("INSERT INTO user_activity_logs").WithArgs(1, "subscription_deleted", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).WillReturnResult(pgxmock.NewResult("INSERT", 1))

		req, _ := http.NewRequest("POST", "/subscriptions/delete", strings.NewReader("id=1"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		setSessionUser(t, app, req, 1, false)
		rr := httptest.NewRecorder()
		app.DeleteSubscriptionHandler(rr, req)
		if rr.Code != http.StatusFound {
			t.Errorf("expected 302 Found, got %d", rr.Code)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	t.Run("UpdateSubscriptionHandler_Success", func(t *testing.T) {
		t.Setenv("SESSION_KEY", "THIS_IS_A_MOCK_SESSION_KEY_32_BY")
		t.Setenv("ENCRYPTION_KEY", "THIS_IS_A_MOCK_ENCRYPTION_KEY_32")
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("failed to setup mock db: %v", err)
		}
		defer mock.Close()
		app := setupTestApp(t, mock)

		stubWebhookDNS(t, "93.184.216.34")
		payload := map[string]interface{}{
			"id":               42,
			"keyword":          "updated-keyword",
			"min_severity":     8.0,
			"webhook_url":      "https://example.com/webhook",
			"enable_email":     true,
			"enable_webhook":   true,
			"aggregation_mode": "hourly",
		}
		body, _ := json.Marshal(payload)

		// 1. SELECT user_id FROM user_subscriptions WHERE id = $1 -> returns owner 1
		expectSubscriptionOwner(mock, 42, 1, false, false, false)

		// 2. UPDATE user_subscriptions: the generic webhook is encrypted too, and
		// fields the client did not send are NULL so COALESCE keeps them.
		mock.ExpectExec("(?i)UPDATE user_subscriptions").
			WithArgs("updated-keyword", 8.0, encryptedWebhookArg{plaintext: "https://example.com/webhook", t: t}, nil, nil, true, true, false, false, false, "hourly", nil, 42, 1).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))

		// 3. INSERT INTO user_activity_logs
		mock.ExpectExec("INSERT INTO user_activity_logs").
			WithArgs(1, "subscription_updated", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		req, _ := http.NewRequest("POST", "/subscriptions/update", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		setSessionUser(t, app, req, 1, false)
		rr := httptest.NewRecorder()
		app.UpdateSubscriptionHandler(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 OK, got %d. Body: %s", rr.Code, rr.Body.String())
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})
}

// stubWebhookDNS makes webhook host resolution deterministic for a test.
func stubWebhookDNS(t *testing.T, ip string) {
	t.Helper()
	orig := lookupWebhookIP
	lookupWebhookIP = func(string) ([]net.IP, error) { return []net.IP{net.ParseIP(ip)}, nil }
	t.Cleanup(func() { lookupWebhookIP = orig })
}

// expectSubscriptionOwner mocks the update path's ownership lookup, which also
// reports which webhook URLs are already stored.
func expectSubscriptionOwner(mock pgxmock.PgxPoolIface, subID, owner int, hasWebhook, hasSlack, hasTeams bool) {
	mock.ExpectQuery("(?is)SELECT user_id,.*FROM user_subscriptions WHERE id = \\$1").
		WithArgs(subID).
		WillReturnRows(pgxmock.NewRows([]string{"user_id", "has_webhook", "has_slack", "has_teams"}).
			AddRow(owner, hasWebhook, hasSlack, hasTeams))
}

func postSubscriptionUpdate(t *testing.T, app *App, payload map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", "/subscriptions/update", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	setSessionUser(t, app, req, 1, false)
	rr := httptest.NewRecorder()
	app.UpdateSubscriptionHandler(rr, req)
	return rr
}

// The edit modal does not send webhook URLs or the filter: saving it must keep
// the stored values instead of wiping them.
func TestUpdateSubscriptionHandler_KeepsFieldsNotSent(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)

	expectSubscriptionOwner(mock, 7, 1, true, true, false)
	mock.ExpectExec("(?is)UPDATE user_subscriptions.*webhook_url = COALESCE\\(\\$3, webhook_url\\).*filter_logic = COALESCE\\(\\$12, filter_logic\\)").
		WithArgs("kw", 5.0, nil, nil, nil, true, true, true, false, false, "instant", nil, 7, 1).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectExec("INSERT INTO user_activity_logs").
		WithArgs(1, "subscription_updated", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))

	rr := postSubscriptionUpdate(t, app, map[string]interface{}{
		"id": 7, "keyword": "kw", "min_severity": 5.0,
		"enable_email": true, "enable_webhook": true, "enable_slack": true, "aggregation_mode": "instant",
	})
	if !strings.Contains(rr.Body.String(), "updated successfully") {
		t.Errorf("expected success, got %s", rr.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

// Enabling a channel with no URL sent and none stored must be rejected.
func TestUpdateSubscriptionHandler_RequiresURLForEnabledChannel(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)

	expectSubscriptionOwner(mock, 7, 1, false, false, false)
	rr := postSubscriptionUpdate(t, app, map[string]interface{}{
		"id": 7, "keyword": "kw", "min_severity": 5.0, "enable_teams": true,
	})
	if !strings.Contains(rr.Body.String(), "Teams webhook URL is required") {
		t.Errorf("expected missing URL rejection, got %s", rr.Body.String())
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

// data-sub must be valid JSON whatever the keyword contains, and must never
// carry webhook URLs (they are secrets).
func TestSubscriptionsPage_EditDataIsJSON(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	mock.MatchExpectationsInOrder(false)
	app := setupTestApp(t, mock)

	keyword := `a"b\c, <d>`
	mock.ExpectQuery("(?is)SELECT us.id, us.keyword.*FROM user_subscriptions").
		WithArgs(1).
		WillReturnRows(pgxmock.NewRows([]string{"id", "keyword", "min_severity", "webhook_url", "slack_webhook_url", "teams_webhook_url", "enable_email", "enable_webhook", "enable_slack", "enable_teams", "enable_browser_push", "aggregation_mode", "filter_logic", "team_id"}).
			AddRow(3, keyword, 5.0, "https://secret.example/hook", "ENCRYPTED", "", true, true, true, false, false, "daily", "cisa = true", nil))
	expectBaseQueries(mock, 1)

	req, _ := http.NewRequest("GET", "/subscriptions", nil)
	setSessionUser(t, app, req, 1, false)
	rr := httptest.NewRecorder()
	app.SubscriptionsHandler(rr, req)

	m := regexp.MustCompile(`data-sub="([^"]*)"`).FindStringSubmatch(rr.Body.String())
	if m == nil {
		t.Fatalf("data-sub attribute not found")
	}
	var got map[string]interface{}
	if err := json.Unmarshal([]byte(html.UnescapeString(m[1])), &got); err != nil {
		t.Fatalf("data-sub is not valid JSON: %v (%s)", err, m[1])
	}
	if got["keyword"] != keyword || got["filter_logic"] != "cisa = true" || got["has_webhook"] != true || got["has_teams"] != false {
		t.Errorf("unexpected data-sub: %v", got)
	}
	if strings.Contains(m[1], "secret.example") || strings.Contains(m[1], "ENCRYPTED") {
		t.Errorf("data-sub leaks webhook URLs: %s", m[1])
	}
}

// The update path must apply the same SSRF checks as create, for generic,
// Slack and Teams URLs, before touching the database.
func TestUpdateSubscriptionHandler_RejectsInternalWebhooks(t *testing.T) {
	cases := map[string]string{
		"webhook_url":       "https://internal.example/hook",
		"slack_webhook_url": "https://internal.example/slack",
		"teams_webhook_url": "https://internal.example/teams",
	}
	for field, u := range cases {
		t.Run(field, func(t *testing.T) {
			t.Setenv("TEST_MODE", "")
			stubWebhookDNS(t, "100.64.0.10")
			mock, err := db.SetupTestDB()
			if err != nil {
				t.Fatalf("failed to setup mock db: %v", err)
			}
			defer mock.Close()
			app := setupTestApp(t, mock)

			body, _ := json.Marshal(map[string]interface{}{
				"id": 42, "keyword": "kw", "min_severity": 5.0, field: u,
			})
			req, _ := http.NewRequest("POST", "/subscriptions/update", strings.NewReader(string(body)))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Requested-With", "XMLHttpRequest")
			setSessionUser(t, app, req, 1, false)
			rr := httptest.NewRecorder()
			app.UpdateSubscriptionHandler(rr, req)

			if !strings.Contains(rr.Body.String(), "not allowed") {
				t.Errorf("expected internal webhook rejection, got: %s", rr.Body.String())
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("unexpected DB calls: %v", err)
			}
		})
	}
}

// encryptedWebhookArg is a pgxmock argument matcher asserting that the stored
// webhook value is not the plaintext and decrypts back to the expected plaintext.
type encryptedWebhookArg struct {
	plaintext string
	t         *testing.T
}

func (e encryptedWebhookArg) Match(v interface{}) bool {
	s, ok := v.(string)
	if !ok {
		e.t.Errorf("expected stored webhook to be a string, got %T", v)
		return false
	}
	if s == e.plaintext {
		e.t.Errorf("webhook URL stored as plaintext, expected encrypted ciphertext")
		return false
	}
	if !security.IsSealed(s) {
		e.t.Errorf("stored webhook URL is not sealed with ENCRYPTION_KEY: %q", s)
		return false
	}
	dec := security.OpenSecret(s)
	if dec != e.plaintext {
		e.t.Errorf("decrypted webhook = %q, want %q", dec, e.plaintext)
		return false
	}
	return true
}

// The worker treats "nginx, apache" as two keywords; the dashboard, CSV export
// and RSS feed must match the same way instead of ILIKE-ing the whole string.
func TestKeywordMatching_SplitsCommaSeparatedKeywords(t *testing.T) {
	split := regexp.QuoteMeta("unnest(string_to_array(us.keyword, ','))")

	where, _, _, _, _ := (&App{}).buildDashboardWhereClause(dashboardFilters{}, 1, 0)
	if !regexp.MustCompile(split).MatchString(where) {
		t.Errorf("dashboard WHERE does not split keywords: %s", where)
	}

	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)

	// Export: split keywords, team-less status rows only, bounded result.
	mock.ExpectQuery(`(?s)SELECT DISTINCT c.cve_id.*ucs.team_id IS NULL.*` + split + `.*LIMIT 10000`).
		WithArgs(1).
		WillReturnRows(pgxmock.NewRows([]string{"cve_id", "description", "cvss_score", "cisa_kev", "published_date", "priority"}))
	req := httptest.NewRequest("GET", "/export", nil)
	setSessionUser(t, app, req, 1, false)
	app.ExportCVEsHandler(httptest.NewRecorder(), req)

	mock.ExpectQuery("SELECT id FROM users WHERE rss_feed_token_hash").WithArgs(security.HashToken("tok")).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(1))
	mock.ExpectQuery(`(?s)SELECT DISTINCT c.cve_id.*`+split).
		WithArgs(1, 0.0, "").
		WillReturnRows(pgxmock.NewRows([]string{"cve_id", "description", "cvss_score", "published_date"}))
	app.RSSFeedHandler(httptest.NewRecorder(), httptest.NewRequest("GET", "/feed?token=tok", nil))

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestAlertActionScopeAndConsumption(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	app := setupTestApp(t, mock)
	app.Redis = rdb

	ctx := context.Background()
	ack := strings.Repeat("c", 64)
	mute := strings.Repeat("d", 64)
	for action, token := range map[string]string{models.AlertAcknowledge: ack, models.AlertMute: mute} {
		key := models.AlertActionKey(action, token)
		if err := rdb.Set(ctx, key, `{"user_id":42,"cve_id":7,"keyword":"fixture","subscription_id":17}`, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
	}
	request := func(method, action, token string) int {
		rec := httptest.NewRecorder()
		recReq := httptest.NewRequest(method, "/alert-action?token="+token+"&action="+action, nil)
		app.HandleAlertAction(rec, recReq)
		return rec.Code
	}
	if got := request(http.MethodPost, models.AlertMute, ack); got != http.StatusGone {
		t.Fatalf("acknowledge link used for mute: %d", got)
	}
	if got := request(http.MethodPost, models.AlertAcknowledge, mute); got != http.StatusGone {
		t.Fatalf("mute link used for acknowledge: %d", got)
	}
	if got := request(http.MethodGet, models.AlertMute, mute); got != http.StatusOK {
		t.Fatalf("mute confirmation page: %d", got)
	}
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM user_subscriptions WHERE id = $1 AND user_id = $2")).
		WithArgs(17, 42).WillReturnResult(pgxmock.NewResult("DELETE", 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO user_activity_logs")).
		WithArgs(42, "alert_action", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	if got := request(http.MethodPost, models.AlertMute, mute); got != http.StatusOK {
		t.Fatalf("expected scoped mute success: %d", got)
	}
	if got := request(http.MethodPost, models.AlertMute, mute); got != http.StatusGone {
		t.Fatalf("consumed mute link replay not rejected: %d", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}
