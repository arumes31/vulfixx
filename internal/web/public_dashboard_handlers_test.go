package web

import (
	"context"
	"cve-tracker/internal/db"
	"cve-tracker/internal/models"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v6"
)

func TestPublicDashboardHandler_DefaultView_CacheMiss(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	app := setupTestApp(t, mock)

	// Pre-seed global statsCache with ALL needed stats to avoid DB queries for metrics and stats
	statsCache.Lock()
	statsCache.total = 1
	statsCache.kevCount = 0
	statsCache.critCount = 0
	statsCache.severityCounts = SeverityCounts{Medium: 1}
	statsCache.topCWEs = []CWEStat{{ID: "CWE-1", Name: "A", Count: 1}}
	statsCache.epssDist = []int{1, 0, 0, 0}
	statsCache.Unlock()

	req, _ := http.NewRequest("GET", "/public", nil)

	// 1. Main CVE list
	mock.ExpectQuery("SELECT c.id, c.cve_id").
		WithArgs(20, 0).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "cve_id", "description", "cvss_score", "vector_string", "cisa_kev",
			"published_date", "updated_date", "status", "references", "epss_score", "cwe_id", "cwe_name", "github_poc_count", "greynoise_hits",
			"greynoise_classification", "osv_data", "vendor", "product",
			"affected_products", "priority",
		}).AddRow(201, "CVE-2024-0001", "Desc", 5.0, "V", false,
			time.Now(), time.Now(), "active", []string{},
			0.1, "CWE-1", "A", 0, 0, "", []byte("{}"), "V", "P", []byte("[]"), "P3"))

	// 2. CISA Ransomware
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, cisa_ransomware FROM cves WHERE id = ANY($1)")).
		WithArgs([]int{201}).
		WillReturnRows(pgxmock.NewRows([]string{"id", "cisa_ransomware"}).AddRow(201, false))

	// 3. Trending CVEs
	mock.ExpectQuery("SELECT c.id, c.cve_id.*FROM cves c").
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "cve_id", "description", "cvss_score", "vector_string", "cisa_kev",
			"published_date", "updated_date", "status", "references", "epss_score", "cwe_id", "cwe_name", "github_poc_count", "greynoise_hits",
			"greynoise_classification", "osv_data", "vendor", "product",
			"affected_products",
		}).AddRow(202, "CVE-2024-0002", "Trending", 9.6, "V", true,
			time.Now(), time.Now(), "active", []string{}, 0.1, "CWE-2", "B", 1, 0, "", []byte("{}"), "V", "P", []byte("[]")))

	rr := httptest.NewRecorder()
	app.PublicDashboardHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected status code %d, got %d", http.StatusOK, rr.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled expectations: %s", err)
	}
}

// A page with a failed query is cached only briefly.
func TestPublicDashboardHandler_FailedQueryIsCachedBriefly(t *testing.T) {
	timeout := errors.New("statement timeout")
	for _, tt := range []struct {
		name                         string
		counts, cwes, list, trending error
		want                         time.Duration
	}{
		{"ok", nil, nil, nil, nil, 5 * time.Minute},
		{"counts fail", timeout, nil, nil, nil, incompleteCacheTime},
		{"CWEs fail", nil, timeout, nil, nil, incompleteCacheTime},
		{"list fails", nil, nil, timeout, nil, incompleteCacheTime},
		{"trending fails", nil, nil, nil, timeout, incompleteCacheTime},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mock, err := db.SetupTestDB()
			if err != nil {
				t.Fatal(err)
			}
			defer mock.Close()
			app := setupTestApp(t, mock)
			statsCache.Lock()
			statsCache.total = 0
			statsCache.Unlock()
			failing := func(err error) *pgxmock.Rows { return pgxmock.NewRows([]string{"id"}).RowError(0, err) }
			counts := mock.ExpectQuery("SELECT COUNT.* FROM cves")
			if tt.counts != nil {
				counts.WillReturnError(tt.counts)
			} else {
				counts.WillReturnRows(pgxmock.NewRows(make([]string, 12)).AddRow(5, 0, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0))
				mock.ExpectQuery("SELECT cwe_id").WillReturnRows(failing(tt.cwes))
			}
			mock.ExpectQuery("SELECT.*ORDER BY.*OFFSET").WithArgs(20, 0).WillReturnRows(failing(tt.list))
			mock.ExpectQuery("SELECT.*WHERE c.cisa_kev = true OR").WillReturnRows(failing(tt.trending))
			app.PublicDashboardHandler(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
			if got := app.Redis.TTL(t.Context(), "public_dashboard_default_v2").Val(); got != tt.want {
				t.Errorf("cached for %v, want %v", got, tt.want)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Error(err)
			}
			statsCache.RLock()
			defer statsCache.RUnlock()
			if tt.counts == nil && statsCache.total != 5 {
				t.Errorf("total = %d, want the counted 5", statsCache.total)
			}
		})
	}
}

func TestPublicDashboardHandler_TimedOutRequestIsCachedBriefly(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	timedOut, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	gone, leave := context.WithCancel(t.Context())
	leave()
	for _, tt := range []struct {
		ctx  context.Context
		want time.Duration
	}{{gone, -2}, {timedOut, incompleteCacheTime}} { // -2: no such key
		app.PublicDashboardHandler(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil).WithContext(tt.ctx))
		if got := app.Redis.TTL(t.Context(), "public_dashboard_default_v2").Val(); got != tt.want {
			t.Errorf("%v: cached for %v, want %v", tt.ctx.Err(), got, tt.want)
		}
	}
}

func TestPublicDashboardHandler_CacheHit(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	app := setupTestApp(t, mock)

	// Pre-seed Redis
	cacheKey := "public_dashboard_default_v2"
	cachedData := PublicDashboardData{
		CVEs:      []models.CVE{{CVEID: "CVE-CACHED"}},
		Total:     1,
		MetaTitle: "Cached Title",
		Trending:  []models.CVE{},
	}
	jsonData, _ := json.Marshal(cachedData)
	app.Redis.Set(context.Background(), cacheKey, jsonData, 0)

	req, _ := http.NewRequest("GET", "/public", nil)
	rr := httptest.NewRecorder()
	app.PublicDashboardHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected status code %d, got %d", http.StatusOK, rr.Code)
	}

	// Expectations: No DB queries should be made if cache is hit
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled expectations: %s", err)
	}
}

func TestPublicDashboardHandler_AJAX(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	app := setupTestApp(t, mock)

	// Pre-seed global statsCache
	statsCache.Lock()
	statsCache.total = 1
	statsCache.kevCount = 0
	statsCache.critCount = 0
	statsCache.severityCounts = SeverityCounts{Medium: 1}
	statsCache.topCWEs = []CWEStat{{ID: "CWE-1", Name: "A", Count: 1}}
	statsCache.epssDist = []int{1, 0, 0, 0}
	statsCache.Unlock()

	req, _ := http.NewRequest("GET", "/public?ajax=true", nil)

	// 1. Main CVE list
	mock.ExpectQuery("SELECT c.id, c.cve_id").
		WithArgs(20, 0).
		WillReturnRows(pgxmock.NewRows([]string{
			"id", "cve_id", "description", "cvss_score", "vector_string", "cisa_kev",
			"published_date", "updated_date", "status", "references", "epss_score", "cwe_id", "cwe_name", "github_poc_count", "greynoise_hits",
			"greynoise_classification", "osv_data", "vendor", "product",
			"affected_products", "priority",
		}).AddRow(301, "CVE-2024-AJAX", "Desc", 5.0, "V", false,
			time.Now(), time.Now(), "active", []string{},
			0.1, "CWE-1", "A", 0, 0, "", []byte("{}"), "V", "P", []byte("[]"), "P3"))

	// 2. CISA Ransomware
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, cisa_ransomware FROM cves WHERE id = ANY($1)")).
		WithArgs([]int{301}).
		WillReturnRows(pgxmock.NewRows([]string{"id", "cisa_ransomware"}).AddRow(301, false))

	// No trending query: AJAX responses never show the trending marquee.

	rr := httptest.NewRecorder()
	app.PublicDashboardHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected status code %d, got %d", http.StatusOK, rr.Code)
	}

	if !strings.Contains(rr.Header().Get("Content-Type"), "application/json") {
		t.Errorf("expected JSON content type, got %s", rr.Header().Get("Content-Type"))
	}

	// A filter refresh (page 1) still needs the summary and chart data.
	meta := ajaxMeta(t, rr)
	for _, k := range []string{"Page", "TotalPages", "Total", "SeverityCounts", "TopCWEs", "EPSSDist"} {
		if _, ok := meta[k]; !ok {
			t.Errorf("meta missing %s", k)
		}
	}
	for _, k := range []string{"Trending", "CVEs"} {
		if _, ok := meta[k]; ok {
			t.Errorf("meta must not carry %s", k)
		}
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled expectations: %s", err)
	}
}

func ajaxMeta(t *testing.T, rr *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var resp struct {
		Meta map[string]interface{} `json:"meta"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid AJAX JSON: %v", err)
	}
	return resp.Meta
}

// Infinite-scroll requests only need the next rows and paging info: the
// stats/CWE aggregates must not run and the meta stays small.
func TestPublicDashboardHandler_AJAXScrollSkipsAggregates(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)

	req, _ := http.NewRequest("GET", "/public?q=x&page=2&ajax=true", nil)
	mock.ExpectQuery("SELECT.*COUNT.*total_cves").WithArgs("%x%").
		WillReturnRows(pgxmock.NewRows([]string{"total", "kev", "crit"}).AddRow(45, 0, 0))
	mock.ExpectQuery("SELECT c.id, c.cve_id").WithArgs("%x%", 20, 20).
		WillReturnRows(pgxmock.NewRows([]string{"id"}))

	rr := httptest.NewRecorder()
	app.PublicDashboardHandler(rr, req)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
	meta := ajaxMeta(t, rr)
	if len(meta) != 3 || meta["Page"] != 2.0 || meta["TotalPages"] != 3.0 || meta["CanScroll"] != true {
		t.Errorf("expected only Page/TotalPages/CanScroll, got %v", meta)
	}
}

// ORDER BY always breaks ties with c.id DESC, so the keyset tie-break must be
// "id <" for ascending sorts too, or the next page repeats or skips rows.
func TestFetchPublicDashboardCVEs_AscendingCursorTieBreak(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)

	mock.ExpectQuery(`c\.cvss_score > \$1::numeric OR \(c\.cvss_score = \$2::numeric AND c\.id < \$3\)\).*ORDER BY c\.cvss_score ASC NULLS LAST, c\.id DESC`).
		WithArgs("5.0", "5.0", 42, 20, 0).
		WillReturnRows(pgxmock.NewRows([]string{"id"}))

	filters := publicDashboardFilters{sort: "severity", order: "asc", cursorStr: "5.0", cursorIDStr: "42", pageSize: 20}
	if _, err := app.fetchPublicDashboardCVEs(context.Background(), filters, " WHERE (1=1) ", nil, 1); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

// Invalid dates used to be passed to Postgres as timestamptz and fail the
// whole page with a 500; they are now dropped.
func TestDashboardFilters_DropInvalidDates(t *testing.T) {
	app := &App{}
	req := httptest.NewRequest("GET", "/dashboard?start_date=foo&end_date=2024-02-01", nil)
	if f := app.parseDashboardFilters(req); f.startDate != "" || f.endDate != "2024-02-01" {
		t.Errorf("dashboard: got start=%q end=%q", f.startDate, f.endDate)
	}
	req = httptest.NewRequest("GET", "/?start_date=2024-01-01&end_date=2024-13-40", nil)
	if f := app.parsePublicDashboardFilters(req); f.startDate != "2024-01-01" || f.endDate != "" {
		t.Errorf("public: got start=%q end=%q", f.startDate, f.endDate)
	}
}

func TestPublicDashboardHandler_QueryErrors(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	app := setupTestApp(t, mock)

	// We need to trigger non-default whereClause to avoid statsCache
	req, _ := http.NewRequest("GET", "/public?q=error", nil)

	// 1. Metrics query error
	mock.ExpectQuery("SELECT.*COUNT.*total_cves").
		WithArgs("%error%").
		WillReturnError(fmt.Errorf("metrics error"))

	// 2. Main CVE list error
	mock.ExpectQuery("SELECT c.id, c.cve_id").
		WithArgs("%error%", 20, 0).
		WillReturnError(fmt.Errorf("query error"))

	// 3. Stats error
	mock.ExpectQuery("SELECT.*COUNT.*FILTER.*cvss_score").
		WithArgs("%error%").
		WillReturnError(fmt.Errorf("stats error"))

	// Trending CVEs error
	mock.ExpectQuery("SELECT c.id, c.cve_id.*FROM cves c").
		WillReturnError(fmt.Errorf("trending error"))

	rr := httptest.NewRecorder()
	app.PublicDashboardHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected status code %d, got %d", http.StatusOK, rr.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled expectations: %s", err)
	}
}
