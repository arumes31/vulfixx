package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"cve-tracker/internal/db"
	"github.com/alicebob/miniredis/v2"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pashagolub/pgxmock/v6"
	"github.com/redis/go-redis/v9"
)

func TestResendVerificationInlineHandler(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("failed to start miniredis: %v", err)
	}
	defer mr.Close()

	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	app := setupTestApp(t, mock)
	app.Redis = redis.NewClient(&redis.Options{Addr: mr.Addr()})

	oldPool := db.WebPool
	db.WebPool = mock
	defer func() { db.WebPool = oldPool }()

	tests := []struct {
		name       string
		method     string
		formValues map[string]string
		setupRedis func()
		wantBody   string // optional substring match
	}{
		{
			name:       "Method Not Allowed",
			method:     http.MethodGet,
			formValues: nil,
			wantBody:   "Method not allowed",
		},
		{
			name:   "Missing Captcha",
			method: http.MethodPost,
			formValues: map[string]string{
				"email": "test@example.com",
			},
			wantBody: "Invalid captcha answer",
		},
		{
			name:   "Invalid Email",
			method: http.MethodPost,
			formValues: map[string]string{
				"email":   "invalid",
				"captcha": "10",
			},
			wantBody: "If this email is registered and unverified, a new verification link has been sent.",
		},
		{
			name:   "Per-IP Rate Limit Exceeded",
			method: http.MethodPost,
			formValues: map[string]string{
				"email": "test@example.com",
			},
			setupRedis: func() {
				_ = mr.Set("resend_limit:127.0.0.1", "5")
			},
			wantBody: "If this email is registered and unverified, a new verification link has been sent.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mr.FlushAll()
			if tt.setupRedis != nil {
				tt.setupRedis()
			}

			var req *http.Request
			if tt.method == http.MethodPost && tt.formValues != nil {
				form := url.Values{}
				for k, v := range tt.formValues {
					form.Set(k, v)
				}
				req = httptest.NewRequest(tt.method, "/resend", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("X-Requested-With", "XMLHttpRequest")
			} else {
				req = httptest.NewRequest(tt.method, "/resend", nil)
				req.Header.Set("X-Requested-With", "XMLHttpRequest")
			}

			req.RemoteAddr = "127.0.0.1:1234"
			session, _ := app.SessionStore.Get(req, "vulfixx-session")
			session.Values["captcha_answer"] = 10
			session.Values["captcha_id"], _ = newCaptchaID()
			cookieRR := httptest.NewRecorder()
			_ = session.Save(req, cookieRR)
			for _, c := range cookieRR.Result().Cookies() {
				req.AddCookie(c)
			}

			rr := httptest.NewRecorder()
			app.ResendVerificationInlineHandler(rr, req)

			if tt.wantBody != "" {
				if !strings.Contains(rr.Body.String(), tt.wantBody) {
					t.Errorf("expected body to contain %q, got %q", tt.wantBody, rr.Body.String())
				}
			}
		})
	}
}

// The address may have been verified by a parallel registration: the rollback after a
// failed mail must leave such an account alone.
func TestRegisterHandler_RollbackKeepsVerifiedAccounts(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	app.AsynqClient = nil // the mail cannot be queued
	mock.ExpectExec("INSERT INTO users").
		WithArgs("new@example.com", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	mock.ExpectExec("DELETE FROM users WHERE email = \\$1 AND is_email_verified = FALSE").
		WithArgs("new@example.com").WillReturnResult(pgxmock.NewResult("DELETE", 1))

	form := url.Values{"email": {"new@example.com"}, "password": {"password123"}, "password_confirm": {"password123"}, "captcha": {"10"}}
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	session, _ := app.SessionStore.Get(req, "vulfixx-session")
	session.Values["captcha_answer"] = 10
	session.Values["captcha_id"], _ = newCaptchaID()
	app.RegisterHandler(httptest.NewRecorder(), req)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}

// A taken email must get the same response as a new account (no enumeration),
// while a genuine database failure must not pretend to succeed.
func TestRegisterHandler_DuplicateEmailNotDisclosed(t *testing.T) {
	cases := []struct {
		name     string
		dbErr    error
		wantCode int
		wantBody string
	}{
		{"duplicate", &pgconn.PgError{Code: "23505"}, http.StatusOK, "Registration successful"},
		{"db failure", errors.New("connection reset"), http.StatusInternalServerError, "Registration failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock, err := db.SetupTestDB()
			if err != nil {
				t.Fatalf("failed to setup mock db: %v", err)
			}
			defer mock.Close()
			oldPool := db.WebPool
			db.WebPool = mock
			defer func() { db.WebPool = oldPool }()
			app := setupTestApp(t, mock)

			mock.ExpectExec("INSERT INTO users").
				WithArgs("taken@example.com", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
				WillReturnError(tc.dbErr)

			form := url.Values{"email": {"Taken@Example.com"}, "password": {"password123"}, "password_confirm": {"password123"}, "captcha": {"10"}}
			req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.RemoteAddr = "198.51.100.7:1234"
			session, _ := app.SessionStore.Get(req, "vulfixx-session")
			session.Values["captcha_answer"] = 10
			session.Values["captcha_id"], _ = newCaptchaID()

			rr := httptest.NewRecorder()
			app.RegisterHandler(rr, req)
			if rr.Code != tc.wantCode || !strings.Contains(rr.Body.String(), tc.wantBody) {
				t.Errorf("got %d %q, want %d containing %q", rr.Code, rr.Body.String(), tc.wantCode, tc.wantBody)
			}
		})
	}
}

// With a client-side session store the old cookie still carries the captcha
// after it was used; replaying it must be rejected server-side.
func TestConsumeCaptcha_RejectsReplayedCookie(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)

	capRR := httptest.NewRecorder()
	app.CaptchaHandler(capRR, httptest.NewRequest(http.MethodGet, "/captcha", nil))
	cookies := capRR.Result().Cookies()
	consume := func() bool {
		req := httptest.NewRequest(http.MethodPost, "/resend", nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		return app.consumeCaptcha(httptest.NewRecorder(), req, "10")
	}
	if !consume() {
		t.Fatal("first use of a valid captcha was rejected")
	}
	if consume() {
		t.Fatal("replayed captcha cookie was accepted")
	}
}

// The resend lookup gets the as-typed address so an exact-case account wins
// over a case duplicate; rate limits still key on the normalized address.
func TestResendVerificationInline_PassesTypedEmail(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	oldPool := db.WebPool
	db.WebPool = mock
	defer func() { db.WebPool = oldPool }()

	mock.ExpectBegin()
	mock.ExpectQuery("SELECT id, is_email_verified").WithArgs("mixed@example.com", "Mixed@Example.com").
		WillReturnRows(pgxmock.NewRows([]string{"id", "is_email_verified", "verification_resend_count", "last_verification_resend_at", "email_verify_token"}).
			AddRow(4, true, 0, nil, nil))
	mock.ExpectRollback()

	form := url.Values{"email": {"Mixed@Example.com"}, "captcha": {"10"}}
	req := httptest.NewRequest(http.MethodPost, "/resend", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	session, _ := app.SessionStore.Get(req, "vulfixx-session")
	session.Values["captcha_answer"] = 10
	session.Values["captcha_id"], _ = newCaptchaID()

	app.ResendVerificationInlineHandler(httptest.NewRecorder(), req)
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}
