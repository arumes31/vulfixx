package db

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestKeywordDSNQuotesValues(t *testing.T) {
	password := `p' sslmode=disable \x`
	cfg, err := pgxpool.ParseConfig(keywordDSN("db", "5432", "u", password, "n", "require"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConnConfig.Password != password {
		t.Errorf("password = %q, want %q", cfg.ConnConfig.Password, password)
	}
	if cfg.ConnConfig.TLSConfig == nil {
		t.Error("password content overrode sslmode")
	}
}
