package auth

import (
	"cve-tracker/internal/db"
	"cve-tracker/internal/security"
	"database/sql"
	"fmt"
	"os"
	"testing"

	"github.com/pressly/goose/v3"
)

// Tokens from before migration 13 must keep working after the update, after a rollback to
// an older version and after Down and Up. Runs in a database of its own on DB_HOST.
func TestUpgradeKeepsTokensWorking(t *testing.T) {
	if os.Getenv("DB_HOST") == "" {
		t.Skip("needs PostgreSQL on DB_HOST")
	}
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	connect := func(name string) *sql.DB {
		conn, err := sql.Open("pgx", fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable",
			os.Getenv("DB_HOST"), os.Getenv("DB_PORT"), os.Getenv("DB_USER"), os.Getenv("DB_PASSWORD"), name))
		must(err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	const name, dir = "vulfixx_upgrade_test", "../db/sql/migrations"
	admin := connect(os.Getenv("DB_NAME"))
	_, err := admin.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)")
	must(err)
	_, err = admin.Exec("CREATE DATABASE " + name)
	must(err)
	conn := connect(name)
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := conn.Exec(query, args...)
		must(err)
	}

	goose.SetBaseFS(nil)
	must(goose.SetDialect("postgres"))
	must(goose.UpToContext(ctx, conn, dir, 12))
	hash, err := HashPassword("password-1")
	must(err)
	exec("INSERT INTO users (email, password_hash, email_verify_token, rss_feed_token) VALUES ('a@example.com', $1, 'link', 'feed')", hash)
	exec("INSERT INTO teams (name, invite_code) VALUES ('team', 'invite')")

	t.Setenv("DB_NAME", name)
	t.Setenv("DB_SSLMODE", "disable")
	t.Setenv("ENCRYPTION_KEY", "test-key")
	must(db.InitDB())
	t.Cleanup(db.CloseDB)
	check := func(step, feed, invite string) {
		t.Helper()
		must(EncryptLegacySecrets(ctx))
		for query, want := range map[string]string{
			"SELECT rss_feed_token, rss_feed_token_hash FROM users WHERE email = 'a@example.com'": feed,
			"SELECT invite_code, invite_code_hash FROM teams":                                     invite,
		} {
			var stored, hash string
			must(conn.QueryRow(query).Scan(&stored, &hash))
			if !security.IsSealed(stored) || security.OpenSecret(stored) != want || hash != security.HashToken(want) {
				t.Errorf("%s: %q is not stored as sealed value and hash", step, want)
			}
		}
	}
	check("update", "feed", "invite")
	must(VerifyEmail(ctx, "link", "password-1"))

	// The older version knows nothing of the hashes.
	exec("UPDATE users SET rss_feed_token = 'feed2'")
	exec("UPDATE teams SET invite_code = 'invite2'")
	check("rollback and update", "feed2", "invite2")

	goose.SetBaseFS(nil)
	must(goose.DownToContext(ctx, conn, dir, 12))
	must(goose.UpToContext(ctx, conn, dir, 13))
	check("down and up", "feed2", "invite2")

	// Tokens of this version, from the mail back to the database.
	token, err := Register(ctx, "b@example.com", "password-1")
	must(err)
	id, resent, _, _, err := ResendVerificationToken(ctx, "b@example.com")
	must(err)
	if VerifyEmail(ctx, token, "password-1") == nil {
		t.Error("the link from before the resend still works")
	}
	must(VerifyEmail(ctx, resent, "password-1"))
	oldToken, newToken, err := RequestEmailChange(ctx, id, "c@example.com")
	must(err)
	if done, _, _, err := ConfirmEmailChange(ctx, oldToken); err != nil || done {
		t.Errorf("first confirmation: done = %v, err = %v", done, err)
	}
	if done, email, _, err := ConfirmEmailChange(ctx, newToken); err != nil || !done || email != "c@example.com" {
		t.Errorf("second confirmation: done = %v, email = %q, err = %v", done, email, err)
	}

	for _, tt := range []struct {
		pool db.DBPool
		want string
	}{{db.WebPool, "30s"}, {db.Pool, "0"}} {
		var got string
		must(tt.pool.QueryRow(ctx, "SHOW statement_timeout").Scan(&got))
		if got != tt.want {
			t.Errorf("statement_timeout = %s, want %s", got, tt.want)
		}
	}
}
