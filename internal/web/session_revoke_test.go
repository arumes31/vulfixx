package web

import (
	"context"
	"cve-tracker/internal/auth"
	"cve-tracker/internal/db"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/sessions"
	"github.com/pashagolub/pgxmock/v6"
)

// redisSessionApp returns an app on the Redis session store and the cookie of a session
// that is signed in as user 1.
func redisSessionApp(t *testing.T, mock pgxmock.PgxPoolIface) (*App, *http.Cookie) {
	t.Helper()
	app := setupTestApp(t, mock)
	oldStore := store
	t.Cleanup(func() { store = oldStore })
	rs, err := InitRedisSession(app.Redis, nil, false)
	if err != nil {
		t.Fatalf("InitRedisSession: %v", err)
	}
	app.SessionStore = rs

	req, rr := httptest.NewRequest("GET", "/", nil), httptest.NewRecorder()
	session, _ := rs.Get(req, "vulfixx-session")
	session.Values["user_id"] = 1
	session.Values["login_at"] = app.Now().Unix()
	if err := session.Save(req, rr); err != nil {
		t.Fatalf("save session: %v", err)
	}
	app.EnforceConcurrentSessions(context.Background(), 1, session.ID)
	return app, rr.Result().Cookies()[0]
}

func loadSession(t *testing.T, app *App, cookie *http.Cookie) (*http.Request, *sessions.Session) {
	t.Helper()
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(cookie)
	session, err := app.SessionStore.Get(req, "vulfixx-session")
	if err != nil {
		t.Fatalf("load session: %v", err)
	}
	return req, session
}

// A request that loaded the session before it was revoked must not write it back, not
// even when another request with the same cookie saves something in between.
func TestRevokedSessionStaysRevoked(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	app, cookie := redisSessionApp(t, mock)
	key := sessionKeyPrefix + cookie.Value

	inFlight, session := loadSession(t, app, cookie)
	if err := session.Save(inFlight, httptest.NewRecorder()); err != nil {
		t.Fatalf("saving a live session: %v", err)
	}
	app.RevokeUserSessions(context.Background(), 1, "")

	later, fresh := loadSession(t, app, cookie)
	fresh.Values["captcha_answer"] = 10
	if err := fresh.Save(later, httptest.NewRecorder()); err != nil {
		t.Fatalf("a revoked cookie should still get a new session: %v", err)
	}
	if fresh.ID == cookie.Value {
		t.Error("the new session reuses the revoked id")
	}
	if err := session.Save(inFlight, httptest.NewRecorder()); !errors.Is(err, errSessionRevoked) {
		t.Errorf("Save after revocation = %v, want errSessionRevoked", err)
	}
	if n, _ := app.Redis.Exists(context.Background(), key).Result(); n != 0 {
		t.Error("the revoked session exists again")
	}
	check, _ := loadSession(t, app, cookie)
	if id, ok := app.GetActiveUserID(check); ok {
		t.Errorf("the revoked cookie is signed in as user %d", id)
	}
}

// A client that disconnects during login or password change must not leave a session
// behind that nothing can revoke.
func TestSessionTrackingSurvivesDisconnect(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	app, cookie := redisSessionApp(t, mock)
	ctx := context.Background()
	gone, cancel := context.WithCancel(ctx)
	cancel()

	app.Redis.Del(ctx, "user_sessions:1")
	app.EnforceConcurrentSessions(gone, 1, cookie.Value)
	if n := app.Redis.ZCard(ctx, "user_sessions:1").Val(); n != 1 {
		t.Fatalf("%d sessions tracked, want 1", n)
	}
	app.RevokeUserSessions(gone, 1, "")
	if n := app.Redis.Exists(ctx, sessionKeyPrefix+cookie.Value, "user_sessions:1").Val(); n != 0 {
		t.Error("the session was not revoked")
	}

	// A session that cannot be tracked is ended.
	_, cookie = redisSessionApp(t, mock)
	app.Redis.Set(ctx, sessionKeyPrefix+cookie.Value, "x", time.Minute)
	app.Redis.Set(ctx, "user_sessions:1", "not a sorted set", time.Minute)
	app.EnforceConcurrentSessions(ctx, 1, cookie.Value)
	if app.Redis.Exists(ctx, sessionKeyPrefix+cookie.Value).Val() != 0 {
		t.Error("an untracked session stays signed in")
	}
}

// The 2FA step must not carry over the values of the session the login came with.
func TestLogin_TOTPStepStartsEmptySession(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	app, cookie := redisSessionApp(t, mock)

	hash, err := auth.HashPassword("password")
	if err != nil {
		t.Fatal(err)
	}
	mock.ExpectQuery("SELECT id, email, password_hash").WithArgs("other@example.com", "other@example.com").
		WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
			AddRow(2, "other@example.com", hash, true, true, "SECRET", false))
	mock.ExpectExec("INSERT INTO user_activity_logs").WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))

	form := url.Values{"email": {"other@example.com"}, "password": {"password"}}
	req := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	app.LoginHandler(rr, req)

	if !strings.Contains(rr.Body.String(), `name="totp_code"`) {
		t.Fatal("expected the TOTP form")
	}
	session, _ := app.SessionStore.Get(req, "vulfixx-session")
	if id, _ := getSessionInt(session.Values["pre_auth_user_id"]); id != 2 {
		t.Errorf("pre_auth_user_id = %d, want 2", id)
	}
	if session.Values["user_id"] != nil || session.ID == cookie.Value {
		t.Errorf("the pre-auth session kept the old one: id reused %v, values %v", session.ID == cookie.Value, session.Values)
	}
}

func TestGetActiveUserID_SessionLifetime(t *testing.T) {
	now := time.Now()
	app := &App{SessionStore: sessions.NewCookieStore([]byte("test-secret")), Now: func() time.Time { return now }}
	for name, tt := range map[string]struct {
		loginAt any
		want    bool
	}{
		"new":            {now.Unix(), true},
		"almost_expired": {now.Add(-sessionMaxLifetime + time.Minute).Unix(), true},
		"expired":        {now.Add(-sessionMaxLifetime - time.Minute).Unix(), false},
		"no_login_time":  {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			session, _ := app.SessionStore.Get(req, "vulfixx-session")
			session.Values["user_id"] = 1
			if tt.loginAt != nil {
				session.Values["login_at"] = tt.loginAt
			}
			if _, ok := app.GetActiveUserID(req); ok != tt.want {
				t.Errorf("signed in = %v, want %v", ok, tt.want)
			}
		})
	}
}
