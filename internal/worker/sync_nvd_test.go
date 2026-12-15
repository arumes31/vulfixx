package worker

import (
	"context"
	"cve-tracker/internal/config"
	"cve-tracker/internal/db"
	"cve-tracker/internal/models"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v5"
	"github.com/redis/go-redis/v9"
)

func TestGetBackfillProgress(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	w := &Worker{Pool: mock}
	ctx := context.Background()

	t.Run("valid row", func(t *testing.T) {
		mock.ExpectQuery("SELECT value FROM sync_state WHERE key = 'nvd_backfill_index'").
			WillReturnRows(pgxmock.NewRows([]string{"value"}).AddRow("42"))

		progress := w.getBackfillProgress(ctx)
		if progress != 42 {
			t.Errorf("expected 42, got %d", progress)
		}

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("there were unfulfilled expectations: %s", err)
		}
	})

	t.Run("no rows error", func(t *testing.T) {
		mock.ExpectQuery("SELECT value FROM sync_state WHERE key = 'nvd_backfill_index'").
			WillReturnError(pgx.ErrNoRows)

		progress := w.getBackfillProgress(ctx)
		if progress != 0 {
			t.Errorf("expected 0, got %d", progress)
		}

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("there were unfulfilled expectations: %s", err)
		}
	})

	t.Run("invalid integer parsing", func(t *testing.T) {
		mock.ExpectQuery("SELECT value FROM sync_state WHERE key = 'nvd_backfill_index'").
			WillReturnRows(pgxmock.NewRows([]string{"value"}).AddRow("not_an_int"))

		progress := w.getBackfillProgress(ctx)
		if progress != 0 {
			t.Errorf("expected 0, got %d", progress)
		}

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("there were unfulfilled expectations: %s", err)
		}
	})
}

func cpeModel() models.CVE {
	return models.CVE{
		CVEID:       "CVE-2026-1000",
		Description: "flaw",
		Configurations: models.CVEConfigurations{{Nodes: []models.ConfigNode{{CPEMatch: []models.CPEMatch{
			{Criteria: "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*", Vulnerable: true},
		}}}}},
	}
}

func TestEnrichCVEWithVendorProduct_HeuristicOnLLMError(t *testing.T) {
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer llmSrv.Close()
	orig := config.AppConfig
	defer func() { config.AppConfig = orig }()
	config.AppConfig.LLMProvider = "ollama"
	config.AppConfig.LLMEndpoint = llmSrv.URL
	config.AppConfig.LLMTimeout = 5

	model := cpeModel()
	_, err := (&Worker{}).enrichCVEWithVendorProduct(context.Background(), &model, false)
	if err == nil {
		t.Fatal("expected the LLM error to be reported")
	}
	if model.Vendor == "" || model.Product == "" || len(model.AffectedProducts) == 0 {
		t.Errorf("heuristic fallback skipped on LLM error: vendor=%q product=%q affected=%v", model.Vendor, model.Product, model.AffectedProducts)
	}
}

func TestEnrichCVEWithVendorProduct_KeepsLLMProductsAlongsideCPE(t *testing.T) {
	model := cpeModel()
	// As added by a successful LLM extraction.
	model.AddAffectedProduct("llmvendor", "llmproduct", "", true)

	if _, err := (&Worker{}).enrichCVEWithVendorProduct(context.Background(), &model, true); err != nil {
		t.Fatal(err)
	}
	var haveLLM, haveCPE bool
	for _, p := range model.AffectedProducts {
		haveLLM = haveLLM || p.Vendor == "llmvendor"
		haveCPE = haveCPE || strings.EqualFold(p.Product, "widget")
	}
	if !haveLLM || !haveCPE {
		t.Errorf("affected products = %+v, want both CPE and LLM products", model.AffectedProducts)
	}
}

// TestNVDIncremental_WindowAndCursor checks the requested lastMod window (overlap
// and 120-day cap) and that the sync cursor only advances when every save worked.
func TestNVDIncremental_WindowAndCursor(t *testing.T) {
	orig := config.AppConfig
	defer func() { config.AppConfig = orig }()
	config.AppConfig.LLMProvider = "none"

	var gotStart, gotEnd string
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotStart, gotEnd = r.URL.Query().Get("lastModStartDate"), r.URL.Query().Get("lastModEndDate")
		_, _ = w.Write([]byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","published":"2026-01-01T00:00:00","lastModified":"2026-01-02T00:00:00","descriptions":[{"lang":"en","value":"x"}]}}]}`))
	}))
	defer nvd.Close()
	t.Setenv("NVD_API_URL", nvd.URL)

	lastSync := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC) // > 120 days before now
	wantStart := lastSync.Add(-15 * time.Minute)
	wantEnd := wantStart.Add(120 * 24 * time.Hour)

	t.Run("save_failure_keeps_cursor", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		w := &Worker{Pool: mock, HTTP: http.DefaultClient, enrichmentQueue: make(chan int, 10)}

		mock.ExpectQuery("SELECT last_run FROM worker_sync_stats").WillReturnRows(pgxmock.NewRows([]string{"last_run"}).AddRow(lastSync))
		mock.ExpectBegin().WillReturnError(errors.New("db down"))
		mock.ExpectExec("INSERT INTO worker_sync_stats") // must stay unmet

		w.runFullSync(context.Background(), false, 0)

		if gotStart != wantStart.Format(time.RFC3339) || gotEnd != wantEnd.Format(time.RFC3339) {
			t.Errorf("window = %s .. %s, want %s .. %s", gotStart, gotEnd, wantStart.Format(time.RFC3339), wantEnd.Format(time.RFC3339))
		}
		err := mock.ExpectationsWereMet()
		if err == nil || !strings.Contains(err.Error(), "worker_sync_stats") {
			t.Errorf("sync cursor was advanced despite a failed save (unmet expectations: %v)", err)
		}
	})

	t.Run("success_advances_to_window_end", func(t *testing.T) {
		mock, _ := pgxmock.NewPool()
		defer mock.Close()
		w := &Worker{Pool: mock, HTTP: http.DefaultClient, enrichmentQueue: make(chan int, 10)}

		mock.ExpectQuery("SELECT last_run FROM worker_sync_stats").WillReturnRows(pgxmock.NewRows([]string{"last_run"}).AddRow(lastSync))
		mock.ExpectBegin()
		mock.ExpectBatch().ExpectQuery("INSERT INTO cves").
			WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
			WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(1))
		mock.ExpectCommit()
		mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs(wantEnd).WillReturnResult(pgxmock.NewResult("INSERT", 1))

		// Alerts are enqueued through asynq, so give it a client on miniredis.
		mr, _ := miniredis.Run()
		defer mr.Close()
		w.Redis = redis.NewClient(&redis.Options{Addr: mr.Addr()})
		w.AsynqClient = newTestAsynqClient(t, mr.Addr())

		w.runFullSync(context.Background(), false, 0)
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
	})
}

func TestNVDUpsert_DoesNotOverwriteWithEmptyValues(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	w := &Worker{Pool: mock}

	mock.ExpectBegin()
	mock.ExpectBatch().ExpectQuery(regexp.QuoteMeta("vendor = COALESCE(NULLIF(EXCLUDED.vendor, ''), cves.vendor)")).
		WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(1))
	mock.ExpectCommit()

	if _, err := w.executeCVEBatchUpsert(context.Background(), []models.CVE{cpeModel()}); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}

func TestGetIncrementalProgress(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	w := &Worker{Pool: mock}
	q := "SELECT value FROM sync_state WHERE key = 'nvd_incremental_progress'"

	mock.ExpectQuery(q).WillReturnRows(pgxmock.NewRows([]string{"value"}).AddRow("2026-12-15T10:40:51Z|150|18277"))
	end, idx, total, ok := w.getIncrementalProgress(context.Background())
	if !ok || idx != 150 || total != 18277 || !end.Equal(time.Date(2026, 12, 15, 10, 40, 51, 0, time.UTC)) {
		t.Errorf("got %v %d %d %v", end, idx, total, ok)
	}

	for _, bad := range []string{"garbage", "2026-12-15T10:40:51Z|150", "2026-12-15T10:40:51Z|x|5", "notatime|5|5", "2026-12-15T10:40:51Z|-1|5"} {
		mock.ExpectQuery(q).WillReturnRows(pgxmock.NewRows([]string{"value"}).AddRow(bad))
		if _, _, _, ok := w.getIncrementalProgress(context.Background()); ok {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
	mock.ExpectQuery(q).WillReturnError(pgx.ErrNoRows)
	if _, _, _, ok := w.getIncrementalProgress(context.Background()); ok {
		t.Error("expected missing row to report no progress")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}
