package web

import (
	"context"
	"cve-tracker/internal/auth"
	"cve-tracker/internal/db"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pashagolub/pgxmock/v6"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

func TestRateLimitSubject(t *testing.T) {
	tests := []struct{ in, want string }{
		{"192.0.2.10", "192.0.2.10"},
		{"::ffff:192.0.2.10", "192.0.2.10"},
		{"2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64"},
		{"2001:db8:1:2:bbbb:cccc:dddd:eeee", "2001:db8:1:2::/64"},
		{"not-an-ip", "not-an-ip"},
	}
	for _, tt := range tests {
		if got := rateLimitSubject(tt.in); got != tt.want {
			t.Errorf("rateLimitSubject(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func postLogin(app *App, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
	req.RemoteAddr = "192.0.2.1:1234"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	app.LoginHandler(rr, req)
	return rr
}

func TestLogin_PerAccountLockout(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	oldPool := db.WebPool
	db.WebPool = mock
	defer func() { db.WebPool = oldPool }()
	app := setupTestApp(t, mock)

	// The account budget is shared across all client addresses and keyed by the
	// normalized email, so case variations hit the same counter.
	app.Redis.Set(context.Background(), loginAccountFailureKey("victim@example.com"), loginAccountMaxFailures, time.Minute)

	rr := postLogin(app, url.Values{"email": {"Victim@Example.com"}, "password": {"password123"}}, nil)
	if !strings.Contains(rr.Body.String(), "Too many attempts") {
		t.Errorf("expected per-account lockout, got body without error")
	}
	// No password check (DB query) must happen while locked.
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unexpected DB calls: %v", err)
	}
}

// A browser that already entered the account's password is held only to the
// per-IP limit, so a locked account stays reachable for its real user.
func TestLogin_KnownDeviceSkipsAccountLockout(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	oldPool := db.WebPool
	db.WebPool = mock
	defer func() { db.WebPool = oldPool }()
	app := setupTestApp(t, mock)
	ctx := context.Background()
	app.Redis.Set(ctx, loginAccountFailureKey("victim@example.com"), loginAccountMaxFailures, time.Minute)

	token := strings.Repeat("ab", 32)
	device := []*http.Cookie{{Name: loginDeviceCookie, Value: token}}
	app.Redis.Set(ctx, loginDeviceKey(token), "42", time.Minute)
	deviceLookup := func(id int) {
		mock.ExpectQuery("SELECT id FROM users WHERE lower\\(email\\)").
			WithArgs("victim@example.com", "victim@example.com").
			WillReturnRows(pgxmock.NewRows([]string{"id"}).AddRow(id))
	}

	deviceLookup(42)
	mock.ExpectQuery("SELECT id, email, password_hash").
		WithArgs("victim@example.com", "victim@example.com").
		WillReturnError(errors.New("no rows"))
	rr := postLogin(app, url.Values{"email": {"victim@example.com"}, "password": {"wrong"}}, device)
	if !strings.Contains(rr.Body.String(), "Invalid credentials") {
		t.Errorf("known device was locked out: want the password to be checked")
	}

	// A token of another user (e.g. a former owner of the address) does not help.
	deviceLookup(43)
	rr = postLogin(app, url.Values{"email": {"victim@example.com"}, "password": {"wrong"}}, device)
	if !strings.Contains(rr.Body.String(), "Too many attempts") {
		t.Errorf("device of another user bypassed the lockout")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestLogin_FailureIncrementsIPAndAccountCounters(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	oldPool := db.WebPool
	db.WebPool = mock
	defer func() { db.WebPool = oldPool }()
	app := setupTestApp(t, mock)

	mock.ExpectQuery("SELECT id, email, password_hash").
		WithArgs("user@example.com", "user@example.com").
		WillReturnError(errors.New("no rows"))

	rr := postLogin(app, url.Values{"email": {"user@example.com"}, "password": {"wrongpass"}}, nil)
	if !strings.Contains(rr.Body.String(), "Invalid credentials") {
		t.Fatalf("expected invalid credentials")
	}
	ctx := context.Background()
	if n, _ := app.Redis.Get(ctx, "login_failures:192.0.2.1").Int(); n != 1 {
		t.Errorf("expected IP counter 1, got %d", n)
	}
	if n, _ := app.Redis.Get(ctx, loginAccountFailureKey("user@example.com")).Int(); n != 1 {
		t.Errorf("expected account counter 1, got %d", n)
	}
}

func TestLogin_FailsClosedWhenRedisUnavailable(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	app.Redis = redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialTimeout: 200 * time.Millisecond})

	rr := postLogin(app, url.Values{"email": {"user@example.com"}, "password": {"password123"}}, nil)
	if !strings.Contains(rr.Body.String(), "temporarily unavailable") {
		t.Errorf("expected fail-closed message when Redis is down")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unexpected DB calls: %v", err)
	}
}

func preAuthCookies(t *testing.T, app *App, attempts int) []*http.Cookie {
	t.Helper()
	req := httptest.NewRequest("POST", "/login", nil)
	session, _ := app.SessionStore.Get(req, "vulfixx-session")
	session.Values["pre_auth_user_id"] = 1
	session.Values["pre_auth_ts"] = time.Now().Unix()
	session.Values["pre_auth_attempts"] = attempts
	rr := httptest.NewRecorder()
	if err := session.Save(req, rr); err != nil {
		t.Fatalf("session.Save: %v", err)
	}
	return rr.Result().Cookies()
}

func TestLogin_PreAuthClearedAfterMaxTOTPAttempts(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	secret := "JBSWY3DPEHPK3PXP"

	mock.ExpectQuery("SELECT is_totp_enabled, COALESCE\\(totp_secret, ''\\) FROM users WHERE id = \\$1").
		WithArgs(1).
		WillReturnRows(pgxmock.NewRows([]string{"is_totp_enabled", "totp_secret"}).AddRow(true, secret))

	rr := postLogin(app, url.Values{"totp_code": {"000000"}}, preAuthCookies(t, app, preAuthMaxAttempts-1))
	if !strings.Contains(rr.Body.String(), "Please sign in again") {
		t.Fatalf("expected pre-auth to be cleared after max attempts")
	}

	// The returned session must no longer carry the pre-auth marker.
	req := httptest.NewRequest("GET", "/login", nil)
	for _, c := range rr.Result().Cookies() {
		req.AddCookie(c)
	}
	session, _ := app.SessionStore.Get(req, "vulfixx-session")
	if _, ok := session.Values["pre_auth_user_id"]; ok {
		t.Errorf("pre_auth_user_id should have been removed from the session")
	}
	if n, _ := app.Redis.Get(context.Background(), totpAccountFailureKey(1)).Int(); n != 1 {
		t.Errorf("expected per-account TOTP failure counter 1, got %d", n)
	}
}

func TestLogin_TOTPAccountLockout(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	app.Redis.Set(context.Background(), totpAccountFailureKey(1), totpAccountMaxFailures, time.Minute)

	rr := postLogin(app, url.Values{"totp_code": {"123456"}}, preAuthCookies(t, app, 0))
	if !strings.Contains(rr.Body.String(), "Too many attempts") {
		t.Errorf("expected per-account TOTP lockout")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unexpected DB calls: %v", err)
	}
}

func TestConsumeTOTP_RejectsReplay(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	app.Now = func() time.Time { return now }
	secret := "JBSWY3DPEHPK3PXP"
	ctx := context.Background()

	code, _ := totp.GenerateCode(secret, now)
	if ok, err := app.consumeTOTP(ctx, 7, code, secret); !ok || err != nil {
		t.Fatalf("first use should succeed: ok=%v err=%v", ok, err)
	}
	if ok, _ := app.consumeTOTP(ctx, 7, code, secret); ok {
		t.Errorf("replayed code must be rejected")
	}
	// An older (but still in-skew) code is rejected too.
	prev, _ := totp.GenerateCode(secret, now.Add(-30*time.Second))
	if ok, _ := app.consumeTOTP(ctx, 7, prev, secret); ok {
		t.Errorf("older code must be rejected after a newer one was used")
	}
	// Other users are unaffected.
	if ok, _ := app.consumeTOTP(ctx, 8, code, secret); !ok {
		t.Errorf("same code for another user should be accepted")
	}
	if ok, _ := app.consumeTOTP(ctx, 9, "000000", secret); ok && code != "000000" {
		t.Errorf("wrong code must be rejected")
	}
}

func TestRevokeUserSessions(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	ctx := context.Background()

	for i, sid := range []string{"a", "b", "c"} {
		app.Redis.Set(ctx, "vulfixx_session:"+sid, "data", time.Hour)
		app.Redis.ZAdd(ctx, "user_sessions:5", redis.Z{Score: float64(i), Member: sid})
	}

	app.RevokeUserSessions(ctx, 5, "b")

	for sid, want := range map[string]int64{"a": 0, "b": 1, "c": 0} {
		if n, _ := app.Redis.Exists(ctx, "vulfixx_session:"+sid).Result(); n != want {
			t.Errorf("session %s exists=%d, want %d", sid, n, want)
		}
	}
	if members, _ := app.Redis.ZRange(ctx, "user_sessions:5", 0, -1).Result(); len(members) != 1 || members[0] != "b" {
		t.Errorf("expected only the kept session to stay tracked, got %v", members)
	}

	app.untrackSession(ctx, 5, "b")
	if n, _ := app.Redis.ZCard(ctx, "user_sessions:5").Result(); n != 0 {
		t.Errorf("expected session to be untracked, %d remain", n)
	}
}

// A guess that is still being checked must already count against the budget,
// otherwise concurrent requests all pass a stale counter read.
func TestLogin_InFlightAttemptCountsAgainstLimit(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	oldPool := db.WebPool
	db.WebPool = mock
	defer func() { db.WebPool = oldPool }()
	app := setupTestApp(t, mock)
	ctx := context.Background()
	ipKey := loginIPFailureKey("192.0.2.1")
	app.Redis.Set(ctx, ipKey, loginIPMaxFailures-1, time.Minute)

	mock.ExpectQuery("SELECT id, email, password_hash").
		WithArgs("user@example.com", "user@example.com").
		WillDelayFor(500 * time.Millisecond).
		WillReturnError(errors.New("no rows"))

	done := make(chan struct{})
	var first *httptest.ResponseRecorder
	go func() {
		defer close(done)
		first = postLogin(app, url.Values{"email": {"user@example.com"}, "password": {"wrongpass"}}, nil)
	}()
	for i := 0; i < 50; i++ {
		if n, _ := app.Redis.Get(ctx, ipKey).Int(); n >= loginIPMaxFailures {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	rr := postLogin(app, url.Values{"email": {"user@example.com"}, "password": {"wrongpass"}}, nil)
	<-done
	// Only one slot was left, so exactly one of the two concurrent guesses may run.
	limited := 0
	for _, r := range []*httptest.ResponseRecorder{first, rr} {
		if strings.Contains(r.Body.String(), "Too many attempts") {
			limited++
		}
	}
	if limited != 1 {
		t.Errorf("expected exactly one of two concurrent attempts to be rejected, got %d", limited)
	}
}

// A correct password must not consume the shared per-network budget, so
// several legitimate 2FA logins from one office IP keep working.
func TestLogin_SuccessRefundsIPAttempt(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	oldPool := db.WebPool
	db.WebPool = mock
	defer func() { db.WebPool = oldPool }()
	app := setupTestApp(t, mock)
	ctx := context.Background()

	hash, err := auth.HashPassword("password123")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	mock.ExpectQuery("SELECT id, email, password_hash").
		WithArgs("user@example.com", "user@example.com").
		WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
			AddRow(1, "user@example.com", hash, false, false, "", false))
	mock.ExpectExec("INSERT INTO user_activity_logs").WillReturnResult(pgxmock.NewResult("INSERT", 1))

	postLogin(app, url.Values{"email": {"user@example.com"}, "password": {"password123"}}, nil)
	if n, _ := app.Redis.Get(ctx, loginIPFailureKey("192.0.2.1")).Int(); n != 0 {
		t.Errorf("expected IP counter 0 after a correct password, got %d", n)
	}
}

func TestReserveAttempts_Concurrent(t *testing.T) {
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("failed to create mock pool: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	ctx := context.Background()

	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if limited, err := app.reserveAttempts(ctx, time.Minute, []string{"rk"}, []int{5}); err == nil && !limited {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != 5 {
		t.Errorf("expected exactly 5 attempts allowed, got %d", got)
	}
	if ttl := app.Redis.TTL(ctx, "rk").Val(); ttl <= 0 {
		t.Errorf("expected counter to carry a TTL, got %v", ttl)
	}
}

// Password re-checks in settings must share the per-account login budget, so
// they cannot be used to brute-force a password around the login limits.
func TestSettingsPasswordCheck_RespectsAccountLockout(t *testing.T) {
	post := func(app *App, path, form string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		setSessionUser(t, app, req, 1, false)
		rr := httptest.NewRecorder()
		if path == "/settings/delete" {
			app.DeleteAccountHandler(rr, req)
		} else {
			app.ChangeEmailHandler(rr, req)
		}
		return rr
	}

	for _, path := range []string{"/settings/delete", "/settings/email"} {
		t.Run(path, func(t *testing.T) {
			mock, err := pgxmock.NewPool()
			if err != nil {
				t.Fatalf("failed to create mock pool: %v", err)
			}
			defer mock.Close()
			mock.MatchExpectationsInOrder(false)
			oldPool := db.WebPool
			db.WebPool = mock
			defer func() { db.WebPool = oldPool }()
			app := setupTestApp(t, mock)
			app.Redis.Set(context.Background(), loginAccountFailureKey("user@example.com"), loginAccountMaxFailures, time.Minute)

			if path == "/settings/delete" {
				mock.ExpectQuery("SELECT email FROM users WHERE id = \\$1").WithArgs(1).
					WillReturnRows(pgxmock.NewRows([]string{"email"}).AddRow("user@example.com"))
			} else {
				mock.ExpectQuery("SELECT email, is_totp_enabled FROM users WHERE id = \\$1").WithArgs(1).
					WillReturnRows(pgxmock.NewRows([]string{"email", "is_totp_enabled"}).AddRow("user@example.com", false))
			}
			// The password is correct: only the lockout may reject it.
			hash, _ := auth.HashPassword("whatever1")
			mock.ExpectQuery("SELECT id, email, password_hash").
				WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
					AddRow(1, "user@example.com", hash, true, false, "", false))
			expectBaseQueries(mock, 1)

			rr := post(app, path, "password=whatever1&new_email=new%40example.com")
			if !strings.Contains(rr.Body.String(), "Invalid password") {
				t.Errorf("expected rejection while the account is locked, got %d: %s", rr.Code, rr.Body.String())
			}
		})
	}
}

// An undecryptable stored secret becomes "". Codes for an empty HMAC key can be
// computed by anyone, so it must never validate.
func TestMatchTOTPCounterRejectsEmptySecret(t *testing.T) {
	now := time.Unix(1700000000, 0)
	code, err := totp.GenerateCodeCustom("", now, totpValidateOpts)
	if err != nil {
		t.Skip("library refuses empty secrets")
	}
	if _, ok := matchTOTPCounter(code, "", now); ok {
		t.Error("a code for the empty secret was accepted")
	}
}

// One network cannot use up the mail budget of someone else's address.
func TestReserveVerificationMail(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	limited := func(ip, email string) bool {
		r := httptest.NewRequest("POST", "/register", nil)
		r.RemoteAddr = ip + ":1234"
		l, err := app.reserveVerificationMail(r, email)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}

	for i := range mailNetworkMaxAttempts {
		if limited("198.51.100.1", "victim+"+strconv.Itoa(i)+"@example.com") {
			t.Fatalf("mail %d from one network was refused", i+1)
		}
	}
	for range 2 * mailAddressMaxAttempts {
		if !limited("198.51.100.1", "Victim@example.com") {
			t.Fatal("one network exceeded its limit")
		}
	}
	for i := mailNetworkMaxAttempts; i < mailAddressMaxAttempts; i++ {
		if limited("203.0.113."+strconv.Itoa(i), "victim@example.com") {
			t.Fatalf("mail %d in total was refused: another network used up the budget", i+1)
		}
	}
	if !limited("203.0.113.200", "victim@example.com") {
		t.Error("the total limit of the address does not apply")
	}
	if limited("203.0.113.200", "someone@example.com") {
		t.Error("the limit applies to other addresses")
	}
}
