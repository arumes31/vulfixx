package auth

import (
	"context"
	"cve-tracker/internal/db"
	"cve-tracker/internal/security"
	"testing"

	"github.com/pashagolub/pgxmock/v6"
)

// sealed matches an encrypted form of the given text.
type sealed string

func (s sealed) Match(v interface{}) bool {
	str, ok := v.(string)
	return ok && security.IsSealed(str) && security.OpenSecret(str) == string(s)
}

func TestEncryptLegacySecrets(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	for _, c := range []struct{ column, table, value, hash string }{
		{"totp_secret", "users", "JBSWY3DP", ""},
		{"rss_feed_token", "users", "feed", ", rss_feed_token_hash = \\$4"},
		{"invite_code", "teams", "invite", ", invite_code_hash = \\$4"},
	} {
		args := []any{sealed(c.value), 4, c.value}
		if c.hash != "" {
			args = append(args, security.HashToken(c.value))
		}
		mock.ExpectQuery("SELECT id, " + c.column + " FROM " + c.table).
			WillReturnRows(pgxmock.NewRows([]string{"id", c.column}).AddRow(4, c.value))
		mock.ExpectExec("UPDATE " + c.table + " SET " + c.column + " = \\$1" + c.hash + " WHERE id = \\$2 AND " + c.column + " = \\$3").
			WithArgs(args...).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	}
	t.Setenv("ENCRYPTION_KEY", "test-key")
	if err := EncryptLegacySecrets(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}
