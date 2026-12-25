package web

import (
	"cve-tracker/internal/config"
	"cve-tracker/internal/db"
	"cve-tracker/internal/security"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"context"
	"regexp"

	"github.com/PuerkitoBio/goquery"
	"github.com/go-chi/chi/v5"
	"github.com/pashagolub/pgxmock/v6"
)

func TestUI_DashboardStructure(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	mock.MatchExpectationsInOrder(true)
	app := setupTestApp(t, mock)

	// Mock data for dashboard
	// Use (?is) for case-insensitive and dot-matches-newline matching
	mock.ExpectQuery("(?is)SELECT.*total_cves.*kev_count.*critical_count.*in_progress_count.*sev_crit.*sev_high.*sev_med.*sev_low.*stat_active.*stat_prog.*stat_res.*stat_ign").
		WithArgs(pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{"total", "kev", "crit", "prog", "sev_crit", "sev_high", "sev_med", "sev_low", "stat_active", "stat_prog", "stat_res", "stat_ign"}).
			AddRow(10, 2, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0))
	mock.ExpectQuery("(?is)SELECT.*c.id, c.cve_id").WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).WillReturnRows(pgxmock.NewRows([]string{"id", "cve_id", "description", "cvss_score", "vector_string", "cisa_kev", "published_date", "updated_date", "status", "references", "notes", "epss_score", "cwe_id", "cwe_name", "github_poc_count", "greynoise_hits", "greynoise_classification", "osv_data", "vendor", "product", "affected_products", "priority"}).
		AddRow(1, "CVE-2024-UI", "UI Test", 9.0, "", true, time.Now(), time.Now(), "active", []string{}, "", 0.5, "CWE-1", "XSS", 0, 0, "", []byte(`{}`), "V", "P", []byte(`[]`), "P0"))
	mock.ExpectQuery("(?is)SELECT cwe_id.*FROM cves").WithArgs(pgxmock.AnyArg()).WillReturnRows(pgxmock.NewRows([]string{"cwe_id", "cwe_name", "cnt"}).AddRow("CWE-79", "XSS", 1))

	expectBaseQueries(mock, 1)

	req, _ := http.NewRequest("GET", "/dashboard", nil)
	setSessionUser(t, app, req, 1, false)

	rr := httptest.NewRecorder()
	app.DashboardHandler(rr, req)

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(rr.Body.String()))
	if err != nil {
		t.Fatalf("failed to parse HTML: %v", err)
	}

	t.Run("CheckCriticalElements", func(t *testing.T) {
		if doc.Find("nav").Length() == 0 {
			t.Errorf("sidebar navigation not found")
		}
		if !strings.Contains(rr.Body.String(), "Threat Intelligence") {
			t.Errorf("Dashboard header not found")
		}
	})

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestUI_RegisterPageStructure(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	mock.MatchExpectationsInOrder(false)
	app := setupTestApp(t, mock)
	expectBaseQueries(mock, 0)

	req, _ := http.NewRequest("GET", "/register", nil)
	rr := httptest.NewRecorder()
	app.RegisterHandler(rr, req)

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(rr.Body.String()))
	if err != nil {
		t.Fatalf("failed to parse HTML: %v", err)
	}

	t.Run("CheckRegisterForm", func(t *testing.T) {
		if doc.Find("input[name='email']").Length() == 0 {
			t.Errorf("email input missing")
		}
		if doc.Find("input[name='password']").Length() == 0 {
			t.Errorf("password input missing")
		}
		if doc.Find("input[name='password_confirm']").Length() == 0 {
			t.Errorf("password_confirm input missing")
		}
	})

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestUI_CVEDetailStructure(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	mock.MatchExpectationsInOrder(false)
	app := setupTestApp(t, mock)

	cveID := "CVE-2024-1234"
	mock.ExpectQuery("(?is)SELECT.*FROM cves WHERE cve_id =").
		WithArgs(cveID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "cve_id", "description", "cvss_score", "vector_string", "cisa_kev", "published_date", "updated_date", "status", "references", "epss_score", "epss_percentile", "cwe_id", "cwe_name", "github_poc_count", "greynoise_hits", "greynoise_classification", "osv_data", "vendor_advisories", "configurations", "vendor", "product", "affected_products", "priority", "exploit_available", "osint_data", "inthewild_data", "greynoise_last_updated", "osv_last_updated", "inthewild_last_updated", "cisa_kev_data", "reference_tags", "github_poc_repos"}).
			AddRow(1, cveID, "Detailed description", 8.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", false, time.Now(), time.Now(), "active", []string{"http://ref.com"}, 0.5, 0.0, "CWE-79", "XSS", 1, 0, "", []byte(`{}`), []byte(`{}`), []byte(`[]`), "V", "P", []byte(`[]`), "P2", false, []byte(`{}`), []byte(`{}`), nil, nil, nil, []byte(`{}`), []string{}, []byte(`[]`)))

	mock.ExpectQuery(regexp.QuoteMeta("SELECT cisa_ransomware FROM cves WHERE cve_id = $1")).
		WithArgs(cveID).
		WillReturnRows(pgxmock.NewRows([]string{"cisa_ransomware"}).AddRow(false))

	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, cve_id, entity_name, entity_type, source, created_at FROM cve_threat_associations WHERE cve_id = $1 ORDER BY entity_name ASC")).
		WithArgs(cveID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "cve_id", "entity_name", "entity_type", "source", "created_at"}))

	mock.ExpectQuery("(?is)SELECT cve_id FROM cves.*WHERE published_date <").WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg()).WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("CVE-2024-1233"))
	mock.ExpectQuery("(?is)SELECT cve_id FROM cves.*WHERE published_date >").WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg()).WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("CVE-2024-1235"))
	mock.ExpectQuery("(?is)SELECT a.name.*FROM assets").WithArgs(1, false).WillReturnRows(pgxmock.NewRows([]string{"name", "keywords"}).AddRow("Server1", []string{"linux"}))

	expectBaseQueries(mock, 1)

	req, _ := http.NewRequest("GET", "/cve/"+cveID, nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", cveID)
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	setSessionUser(t, app, req, 1, false)

	rr := httptest.NewRecorder()
	app.CVEDetailHandler(rr, req)

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(rr.Body.String()))
	if err != nil {
		t.Fatalf("failed to parse HTML: %v", err)
	}

	t.Run("CheckCVEDetails", func(t *testing.T) {
		if !strings.Contains(doc.Text(), cveID) {
			t.Errorf("CVE ID not found in page. Body: %s", rr.Body.String())
		}
	})

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestUI_SettingsPageStructure(t *testing.T) {
	t.Setenv("ENCRYPTION_KEY", "test-key")
	oldSecret := config.AppConfig.WebhookSecret
	config.AppConfig.WebhookSecret = "master-secret"
	defer func() { config.AppConfig.WebhookSecret = oldSecret }()
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	mock.MatchExpectationsInOrder(false)
	app := setupTestApp(t, mock)

	mock.ExpectQuery("(?is)SELECT email, is_totp_enabled FROM users WHERE id =").
		WithArgs(pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{"email", "is_totp_enabled"}).AddRow("test@example.com", false))
	mock.ExpectQuery("(?is)SELECT COALESCE\\(rss_feed_token, ''\\) FROM users WHERE id =").
		WithArgs(pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{"rss_feed_token"}).AddRow(security.SealSecret("feedtok")))

	expectBaseQueries(mock, 1)

	req, _ := http.NewRequest("GET", "/settings", nil)
	setSessionUser(t, app, req, 1, false)

	rr := httptest.NewRecorder()
	app.SettingsHandler(rr, req)

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(rr.Body.String()))
	if err != nil {
		t.Fatalf("failed to parse HTML: %v", err)
	}

	t.Run("CheckSettingsSections", func(t *testing.T) {
		body := rr.Body.String()
		if !strings.Contains(body, "System Preferences") || !strings.Contains(body, "Credentials") {
			t.Errorf("Settings sections (System Preferences or Credentials) not found")
		}
		if doc.Find("form").Length() == 0 {
			t.Errorf("settings form not found")
		}
	})

	t.Run("ShowsFeedURL", func(t *testing.T) {
		if v, _ := doc.Find("#feed_url").Attr("value"); !strings.HasSuffix(v, "/feed?token=feedtok") {
			t.Errorf("feed URL = %q, want it to end in /feed?token=feedtok", v)
		}
	})

	t.Run("ShowsOwnWebhookKey", func(t *testing.T) {
		if v, _ := doc.Find("#webhook_key").Attr("value"); v != security.WebhookKey("master-secret", 1) {
			t.Errorf("webhook key = %q", v)
		}
		if strings.Contains(rr.Body.String(), "master-secret") {
			t.Error("the page shows WEBHOOK_SECRET itself")
		}
	})

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestUI_TeamPageStructure(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	mock.MatchExpectationsInOrder(false)
	app := setupTestApp(t, mock)

	// Mock for team list
	mock.ExpectQuery("(?is)SELECT t.id, t.name, t.invite_code, tm.role, t.created_at").
		WithArgs(pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{"id", "name", "invite_code", "role", "created_at"}).
			AddRow(1, "Team1", "INVITE123", "owner", time.Now()).
			AddRow(2, "Team2", "HIDDEN456", "member", time.Now()))
	mock.ExpectQuery("(?is)SELECT m.team_id, u.id, u.email").
		WithArgs(1).
		WillReturnRows(pgxmock.NewRows([]string{"team_id", "id", "email"}).
			AddRow(1, 7, "member@example.com"))

	expectBaseQueries(mock, 1)

	req, _ := http.NewRequest("GET", "/teams", nil)
	setSessionUser(t, app, req, 1, false)

	rr := httptest.NewRecorder()
	app.TeamsHandler(rr, req)

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(rr.Body.String()))
	if err != nil {
		t.Fatalf("failed to parse HTML: %v", err)
	}

	t.Run("CheckTeamList", func(t *testing.T) {
		if !strings.Contains(doc.Text(), "Team1") {
			t.Errorf("Team name not found")
		}
		if !strings.Contains(rr.Body.String(), "INVITE123") {
			t.Errorf("Invite code not found")
		}
		if strings.Contains(rr.Body.String(), "HIDDEN456") {
			t.Errorf("a member must not see the invite code")
		}
		if n := doc.Find(".rotate-invite").Length(); n != 1 {
			t.Errorf("got %d buttons for a new invite code, want 1 for the owned team", n)
		}
		remove := doc.Find(`.remove-member[data-id="1"][data-user="7"]`)
		if label, _ := remove.Attr("aria-label"); label != "Remove member@example.com from Team1" {
			t.Errorf("remove button label = %q", label)
		}
	})

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}
