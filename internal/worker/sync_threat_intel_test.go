package worker

import (
	"context"
	"cve-tracker/internal/db"
	"net/http"
	"regexp"
	"testing"

	"github.com/pashagolub/pgxmock/v5"
)

// The sync writes exactly the curated list; the remote feed it used to read lived
// in a GitHub namespace nobody owned and was removed.
func TestWorkerSync_ThreatIntel(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	w := NewWorker(mock, db.RedisClient, &EmailSenderMock{}, http.DefaultClient)

	mock.ExpectBegin()
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM cve_threat_associations")).WillReturnResult(pgxmock.NewResult("DELETE", 3))
	for i := 0; i < 11; i++ {
		mock.ExpectExec(regexp.QuoteMeta("INSERT INTO cve_threat_associations")).
			WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
			WillReturnResult(pgxmock.NewResult("INSERT", 1))
	}
	mock.ExpectCommit()
	mock.ExpectExec("INSERT INTO worker_sync_stats").WithArgs("threat_intel_sync").WillReturnResult(pgxmock.NewResult("INSERT", 1))

	w.syncThreatIntel(context.Background())

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}
