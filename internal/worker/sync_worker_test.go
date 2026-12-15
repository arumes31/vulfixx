package worker

import (
	"compress/gzip"
	"context"
	"cve-tracker/internal/db"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v5"
)

func TestWorkerSync_NVD(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mr, err := db.SetupTestRedis()
	if err != nil {
		t.Fatalf("failed to setup miniredis: %v", err)
	}
	defer mr.Close()

	// Mock NVD API
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := NVDResponse{
			TotalResults: 1,
			Vulnerabilities: []NVDCVEEntry{
				{
					CVE: NVDCVE{
						ID:           "CVE-2023-0001",
						Published:    time.Now().Format(time.RFC3339),
						LastModified: time.Now().Format(time.RFC3339),
						Descriptions: []struct {
							Lang  string `json:"lang"`
							Value string `json:"value"`
						}{
							{Lang: "en", Value: "Test vulnerability"},
						},
						References: []struct {
							URL  string   `json:"url"`
							Tags []string `json:"tags"`
						}{
							{URL: "https://www.exploit-db.com/exploits/123", Tags: []string{"Exploit"}},
						},
						Metrics: struct {
							CvssMetricV31 []struct {
								CvssData struct {
									BaseScore    float64 `json:"baseScore"`
									VectorString string  `json:"vectorString"`
								} `json:"cvssData"`
							} `json:"cvssMetricV31"`
							CvssMetricV30 []struct {
								CvssData struct {
									BaseScore    float64 `json:"baseScore"`
									VectorString string  `json:"vectorString"`
								} `json:"cvssData"`
							} `json:"cvssMetricV30"`
							CvssMetricV2 []struct {
								CvssData struct {
									BaseScore    float64 `json:"baseScore"`
									VectorString string  `json:"vectorString"`
								} `json:"cvssData"`
							} `json:"cvssMetricV2"`
						}{
							CvssMetricV31: []struct {
								CvssData struct {
									BaseScore    float64 `json:"baseScore"`
									VectorString string  `json:"vectorString"`
								} `json:"cvssData"`
							}{
								{
									CvssData: struct {
										BaseScore    float64 `json:"baseScore"`
										VectorString string  `json:"vectorString"`
									}{
										BaseScore:    7.5,
										VectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
									},
								},
							},
						},
					},
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer ts.Close()

	t.Run("FullSync_Backfill", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("failed to setup mock db: %v", err)
		}
		defer mock.Close()
		w := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, http.DefaultClient)

		mock.ExpectQuery(regexp.QuoteMeta("SELECT last_run FROM worker_sync_stats WHERE task_name = 'nvd_sync'")).
			WillReturnError(pgx.ErrNoRows)
		mock.ExpectQuery(regexp.QuoteMeta("SELECT value FROM sync_state WHERE key = 'nvd_backfill_index'")).
			WillReturnError(pgx.ErrNoRows)

		mock.ExpectBegin()

		mock.ExpectBatch().ExpectQuery("(?i)INSERT INTO cves").
			WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), 7.5, pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), true).
			WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(1))

		mock.ExpectCommit()

		mock.ExpectExec(regexp.QuoteMeta("INSERT INTO sync_state")).
			WithArgs(pgxmock.AnyArg()).
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		mock.ExpectExec(regexp.QuoteMeta("INSERT INTO worker_sync_stats")).
			WithArgs(pgxmock.AnyArg()).
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		mock.ExpectExec(regexp.QuoteMeta("DELETE FROM sync_state")).
			WithArgs().
			WillReturnResult(pgxmock.NewResult("DELETE", 1))

		oldURL := defaultNVDBaseURL
		defaultNVDBaseURL = ts.URL
		defer func() { defaultNVDBaseURL = oldURL }()

		w.fetchFromNVD(ctx)

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	t.Run("Status_403_RateLimit", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("failed to setup mock db: %v", err)
		}
		defer mock.Close()
		httpClient := &MockHTTPClient{
			DoFunc: func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusForbidden,
					Body:       io.NopCloser(strings.NewReader("Forbidden")),
				}, nil
			},
		}
		w2 := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, httpClient)
		mock.ExpectQuery("SELECT last_run FROM worker_sync_stats WHERE task_name = 'nvd_sync'").WillReturnRows(pgxmock.NewRows([]string{"last_run"}).AddRow(time.Now()))

		shortCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		w2.runFullSync(shortCtx, false, 0)
	})
}

func TestWorkerSync_CISA(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	w := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, http.DefaultClient)

	t.Run("Success", func(t *testing.T) {
		dateAdded := time.Now().Format("2006-01-02")
		ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			resp := CISAKEVResponse{
				Vulnerabilities: []struct {
					CVEID                      string `json:"cveID"`
					VulnerabilityName          string `json:"vulnerabilityName"`
					DateAdded                  string `json:"dateAdded"`
					ShortDescription           string `json:"shortDescription"`
					RequiredAction             string `json:"requiredAction"`
					DueDate                    string `json:"dueDate"`
					KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
					VendorProject              string `json:"vendorProject"`
					Product                    string `json:"product"`
				}{
					{CVEID: "CVE-2023-1111", VulnerabilityName: "Test Vuln", DateAdded: dateAdded, ShortDescription: "Test desc", RequiredAction: "Apply updates", DueDate: "2023-06-01", KnownRansomwareCampaignUse: "Known", VendorProject: "TestVendor", Product: "TestProduct"},
				},
			}
			_ = json.NewEncoder(rw).Encode(resp)
		}))
		defer ts.Close()

		oldURL := defaultCISAKEVURL
		defaultCISAKEVURL = ts.URL
		defer func() { defaultCISAKEVURL = oldURL }()

		lastSync := time.Now().Add(-24 * time.Hour)
		expectKEVUpdates := func(firstSync bool) {
			mock.ExpectQuery("SELECT last_run FROM worker_sync_stats").WillReturnRows(pgxmock.NewRows([]string{"last_run"}).AddRow(lastSync))
			mock.ExpectBegin()
			mock.ExpectQuery("SELECT NOT EXISTS .SELECT 1 FROM cves WHERE cisa_kev = true.").
				WillReturnRows(pgxmock.NewRows([]string{"not_exists"}).AddRow(firstSync))
			mock.ExpectExec("UPDATE cves SET cisa_kev = false, cisa_ransomware = false WHERE cisa_kev = true OR cisa_ransomware = true").WillReturnResult(pgxmock.NewResult("UPDATE", 1))
			mock.ExpectExec("UPDATE cves SET cisa_kev = true WHERE cve_id = ANY").
				WithArgs([]string{"CVE-2023-1111"}).
				WillReturnResult(pgxmock.NewResult("UPDATE", 1))
			mock.ExpectExec("UPDATE cves SET cisa_ransomware = true WHERE cve_id = ANY").
				WithArgs([]string{"CVE-2023-1111"}).
				WillReturnResult(pgxmock.NewResult("UPDATE", 1))
			mock.ExpectExec("UPDATE cves SET cisa_kev_data").WithArgs([]string{"CVE-2023-1111"}, pgxmock.AnyArg()).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		}

		// First sync (no prior KEV rows): no alerts for the whole catalog, only marked as handled.
		expectKEVUpdates(true)
		mock.ExpectExec("UPDATE cves SET kev_alert_enqueued_at = NOW.. WHERE cisa_kev = true AND kev_alert_enqueued_at IS NULL").
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectCommit()
		mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("cisa_kev_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))

		w.fetchFromCISAKEV(context.Background())

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}

		// A CVE that newly enters KEV is re-evaluated for alerts.
		mr, err := db.SetupTestRedis()
		if err != nil {
			t.Fatal(err)
		}
		defer mr.Close()
		w.Redis = db.RedisClient
		asynqOpt := asynq.RedisClientOpt{Addr: mr.Addr()}
		w.AsynqClient = asynq.NewClient(asynqOpt)
		defer func() { _ = w.AsynqClient.Close(); w.AsynqClient = nil }()
		inspector := asynq.NewInspector(asynqOpt)
		defer func() { _ = inspector.Close() }()
		expectNewEntry := func() {
			expectKEVUpdates(false)
			mock.ExpectQuery("SELECT id, cve_id FROM cves WHERE cisa_kev = true AND kev_alert_enqueued_at IS NULL AND cve_id = ANY").WithArgs([]string{"CVE-2023-1111"}).
				WillReturnRows(pgxmock.NewRows([]string{"id", "cve_id"}).AddRow(5, "CVE-2023-1111"))
			mock.ExpectCommit()
		}

		// The enqueue fails: the entry is not marked, so the next sync retries it.
		asynqClient := w.AsynqClient
		w.AsynqClient = nil
		expectNewEntry()
		mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("cisa_kev_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		w.fetchFromCISAKEV(context.Background())
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations after failed enqueue: %v", err)
		}

		w.AsynqClient = asynqClient
		expectNewEntry()
		mock.ExpectExec("UPDATE cves SET kev_alert_enqueued_at = NOW.. WHERE id = ANY").WithArgs([]int{5}).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("cisa_kev_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))

		w.fetchFromCISAKEV(context.Background())

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
		if tasks, _ := inspector.ListPendingTasks("default"); len(tasks) != 1 {
			t.Errorf("alert jobs enqueued = %d, want 1", len(tasks))
		}

		// Listed 45 days ago: outside the 30-day window after a recent sync...
		dateAdded = time.Now().AddDate(0, 0, -45).Format("2006-01-02")
		expectKEVUpdates(false)
		mock.ExpectCommit()
		mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("cisa_kev_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		w.fetchFromCISAKEV(context.Background())
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations for an old listing: %v", err)
		}

		// ...but alerted when the last successful sync was 60 days ago (an outage).
		lastSync = time.Now().AddDate(0, 0, -60)
		expectNewEntry()
		mock.ExpectExec("UPDATE cves SET kev_alert_enqueued_at = NOW.. WHERE id = ANY").WithArgs([]int{5}).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("cisa_kev_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))
		w.fetchFromCISAKEV(context.Background())
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations after an outage: %v", err)
		}
	})

	t.Run("Non200", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusInternalServerError)
		}))
		defer ts.Close()
		oldURL := defaultCISAKEVURL
		defaultCISAKEVURL = ts.URL
		defer func() { defaultCISAKEVURL = oldURL }()
		w.fetchFromCISAKEV(context.Background())
	})
}

func TestWorkerSync_EPSS(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	w := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, http.DefaultClient)

	t.Run("Success", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "application/gzip")
			gz := gzip.NewWriter(rw)
			data := "cve,epss,percentile\nCVE-EPSS-1,0.0123,0.1234\n"
			_, _ = gz.Write([]byte(data))
			_ = gz.Close()
		}))
		defer ts.Close()
		oldURL := defaultEPSSBaseURL
		defaultEPSSBaseURL = ts.URL
		defer func() { defaultEPSSBaseURL = oldURL }()

		mock.ExpectExec("UPDATE cves SET epss_score = u.epss_score, epss_percentile = u.epss_percentile").
			WithArgs([]string{"CVE-EPSS-1"}, []float64{0.0123}, []float64{0.1234}).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("epss_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		w.syncEPSS(ctx)

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})
}

func TestWorkerSync_GitHub(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	w := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, http.DefaultClient)

	t.Run("Success", func(t *testing.T) {
		oldDelay := githubSyncDelay
		githubSyncDelay = 1 * time.Millisecond
		defer func() { githubSyncDelay = oldDelay }()

		// Override any internal URL if possible, or use MockHTTPClient
		httpClient := &MockHTTPClient{
			DoFunc: func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"total_count":42}`)),
				}, nil
			},
		}
		w.HTTP = httpClient

		mock.ExpectQuery("SELECT cve_id FROM cves").WithArgs(githubSyncLimit).WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("CVE-GH-1"))

		mock.ExpectBegin()
		mock.ExpectBatch().ExpectExec("UPDATE cves SET github_poc_count = \\$1, github_poc_repos = \\$2, github_last_updated = NOW\\(\\) WHERE cve_id = \\$3").WithArgs(42, pgxmock.AnyArg(), "CVE-GH-1").WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectCommit()

		mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("github_buzz_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		w.syncGitHubBuzz(ctx)

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})
}
func TestWorkerSync_GreyNoise(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	httpClient := &MockHTTPClient{
		DoFunc: func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.String(), "CVE-GN-1") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"total": 5, "classification": "benign"}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
			}, nil
		},
	}
	w := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, httpClient)

	t.Run("Success", func(t *testing.T) {
		mock.ExpectQuery(regexp.QuoteMeta("SELECT cve_id FROM cves WHERE greynoise_last_updated IS NULL OR greynoise_last_updated < NOW() - INTERVAL '30 days' ORDER BY greynoise_last_updated ASC NULLS FIRST LIMIT 200")).
			WillReturnRows(pgxmock.NewRows([]string{"cve_id"}).AddRow("CVE-GN-1"))

		mock.ExpectBegin()
		mock.ExpectBatch().ExpectExec(regexp.QuoteMeta("UPDATE cves SET greynoise_hits = $1, greynoise_classification = $2, greynoise_last_updated = NOW() WHERE cve_id = $3")).
			WithArgs(5, "benign", "CVE-GN-1").
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectCommit()

		mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("greynoise_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		w.syncGreyNoise(ctx)

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})
}

func TestWorkerSync_OSV(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	httpClient := &MockHTTPClient{
		DoFunc: func(req *http.Request) (*http.Response, error) {
			if req.Method != "GET" {
				return &http.Response{StatusCode: http.StatusMethodNotAllowed, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"id":"GHSA-2024-MOCK-0001","summary":"Test OSV","affected":[{"package":{"name":"test-package","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}`)),
			}, nil
		},
	}
	w := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, httpClient)

	t.Run("Success", func(t *testing.T) {
		mock.ExpectQuery(regexp.QuoteMeta("SELECT id, cve_id, vendor, product, affected_products FROM cves WHERE osv_last_updated IS NULL OR osv_last_updated < NOW() - INTERVAL '30 days' ORDER BY osv_last_updated ASC NULLS FIRST LIMIT 1000")).
			WillReturnRows(pgxmock.NewRows([]string{"id", "cve_id", "vendor", "product", "affected_products"}).AddRow(1, "CVE-OSV-1", "", "", []byte(`[]`)))

		mock.ExpectBegin()
		mock.ExpectBatch().ExpectExec(regexp.QuoteMeta("UPDATE cves SET osv_data = $1, osv_last_updated = NOW(), vendor = $2, product = $3, affected_products = $4 WHERE id = $5")).
			WithArgs(pgxmock.AnyArg(), "Go", "test-package", pgxmock.AnyArg(), 1).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectCommit()

		mock.ExpectExec(regexp.QuoteMeta("INSERT INTO worker_sync_stats (task_name, last_run) VALUES ($1, NOW()) ON CONFLICT (task_name) DO UPDATE SET last_run = NOW(), updated_at = NOW()")).
			WithArgs("osv_sync").
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		w.syncOSV(ctx)

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	t.Run("NoData_StillMarksAsChecked", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("failed to setup mock db: %v", err)
		}
		defer mock.Close()

		httpClient := &MockHTTPClient{
			DoFunc: func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusNotFound,
					Body:       io.NopCloser(strings.NewReader(`{}`)),
				}, nil
			},
		}
		w2 := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, httpClient)

		mock.ExpectQuery(regexp.QuoteMeta("SELECT id, cve_id, vendor, product, affected_products FROM cves WHERE osv_last_updated IS NULL OR osv_last_updated < NOW() - INTERVAL '30 days' ORDER BY osv_last_updated ASC NULLS FIRST LIMIT 1000")).
			WillReturnRows(pgxmock.NewRows([]string{"id", "cve_id", "vendor", "product", "affected_products"}).AddRow(2, "CVE-OSV-NONE", "", "", []byte(`[]`)))

		mock.ExpectBegin()
		mock.ExpectBatch().ExpectExec(regexp.QuoteMeta("UPDATE cves SET osv_last_updated = NOW() WHERE id = $1")).
			WithArgs(2).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectCommit()

		mock.ExpectExec(regexp.QuoteMeta("INSERT INTO worker_sync_stats (task_name, last_run) VALUES ($1, NOW()) ON CONFLICT (task_name) DO UPDATE SET last_run = NOW(), updated_at = NOW()")).
			WithArgs("osv_sync").
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		w2.syncOSV(ctx)

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	// A failed fetch is stamped so it leaves the queue head but retries in about a day.
	t.Run("FetchError_RetriesInADay", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("failed to setup mock db: %v", err)
		}
		defer mock.Close()

		httpClient := &MockHTTPClient{
			DoFunc: func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(""))}, nil
			},
		}
		w3 := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, httpClient)

		mock.ExpectQuery(regexp.QuoteMeta("SELECT id, cve_id, vendor, product, affected_products FROM cves WHERE osv_last_updated IS NULL OR osv_last_updated < NOW() - INTERVAL '30 days' ORDER BY osv_last_updated ASC NULLS FIRST LIMIT 1000")).
			WillReturnRows(pgxmock.NewRows([]string{"id", "cve_id", "vendor", "product", "affected_products"}).AddRow(3, "CVE-OSV-ERR", "", "", []byte(`[]`)))
		mock.ExpectBegin()
		mock.ExpectBatch().ExpectExec(regexp.QuoteMeta("UPDATE cves SET osv_last_updated = NOW() - INTERVAL '29 days' WHERE id = $1")).
			WithArgs(3).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectCommit()
		mock.ExpectExec(regexp.QuoteMeta("INSERT INTO worker_sync_stats (task_name, last_run) VALUES ($1, NOW()) ON CONFLICT (task_name) DO UPDATE SET last_run = NOW(), updated_at = NOW()")).
			WithArgs("osv_sync").
			WillReturnResult(pgxmock.NewResult("INSERT", 1))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		w3.syncOSV(ctx)

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})
}

func TestClearBackfillProgress(t *testing.T) {
	ctx := context.Background()
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	w := &Worker{
		Pool: mock,
	}

	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM sync_state WHERE key = 'nvd_backfill_index'")).
		WithArgs().
		WillReturnResult(pgxmock.NewResult("DELETE", 1))

	w.clearBackfillProgress(ctx)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

// A failed read of the last sync time stops the sync: running without it would
// advance last_run and lose the outage window for good.
func TestWorkerSync_CISA_StopsWithoutBaseline(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	w := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, http.DefaultClient)
	ts := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer ts.Close()
	oldURL := defaultCISAKEVURL
	defaultCISAKEVURL = ts.URL
	defer func() { defaultCISAKEVURL = oldURL }()

	mock.ExpectQuery("SELECT last_run FROM worker_sync_stats").WillReturnError(errors.New("db down"))
	w.fetchFromCISAKEV(context.Background())
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}
