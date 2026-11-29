package worker

import (
	"context"
	"cve-tracker/internal/config"
	"cve-tracker/internal/db"
	"cve-tracker/internal/models"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v5"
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
