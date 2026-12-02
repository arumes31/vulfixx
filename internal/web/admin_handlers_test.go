package web

import (
	"context"
	"cve-tracker/internal/db"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pashagolub/pgxmock/v5"
	"github.com/redis/go-redis/v9"
)

func TestAdminUserManagementHandler(t *testing.T) {
	tests := []struct {
		name           string
		mockExpect     func(mock pgxmock.PgxPoolIface)
		expectedStatus int
	}{
		{
			name: "Success",
			mockExpect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectQuery("SELECT id, email, is_email_verified, is_admin, created_at").
					WillReturnRows(pgxmock.NewRows([]string{"id", "email", "is_email_verified", "is_admin", "created_at"}).
						AddRow(1, "admin@test.com", true, true, time.Now()).
						AddRow(2, "user@test.com", true, false, time.Now()))

				// RenderTemplate expectations
				mock.ExpectQuery("SELECT onboarding_completed FROM users WHERE id = \\$1").WithArgs(1).
					WillReturnRows(pgxmock.NewRows([]string{"onboarding_completed"}).AddRow(true))
				mock.ExpectQuery("SELECT t.id, t.name").WithArgs(1).
					WillReturnRows(pgxmock.NewRows([]string{"id", "name"}).AddRow(1, "Team A"))
			},
			expectedStatus: http.StatusOK,
		},
		{
			name: "DBError",
			mockExpect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectQuery("SELECT id, email, is_email_verified, is_admin, created_at").
					WillReturnError(errors.New("db error"))
			},
			expectedStatus: http.StatusInternalServerError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock, err := db.SetupTestDB()
			if err != nil {
				t.Fatalf("failed to setup mock db: %v", err)
			}
			defer mock.Close()
			app := setupTestApp(t, mock)
			tt.mockExpect(mock)

			req := httptest.NewRequest("GET", "/admin/users", nil)
			session, _ := app.SessionStore.Get(req, "vulfixx-session")
			session.Values["user_id"] = 1
			session.Values["is_admin"] = true
			rr := httptest.NewRecorder()
			_ = session.Save(req, rr)

			req = httptest.NewRequest("GET", "/admin/users", nil)
			for _, c := range rr.Result().Cookies() {
				req.AddCookie(c)
			}

			rr2 := httptest.NewRecorder()
			app.AdminUserManagementHandler(rr2, req)

			if rr2.Code != tt.expectedStatus {
				t.Errorf("expected status %d, got %d", tt.expectedStatus, rr2.Code)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("unmet expectations: %v", err)
			}
		})
	}
}

func TestAdminDeleteUserHandler(t *testing.T) {
	tests := []struct {
		name           string
		method         string
		form           url.Values
		userID         int
		csrfInSession  string
		mockExpect     func(mock pgxmock.PgxPoolIface)
		expectedStatus int
	}{
		{
			name:          "Success",
			method:        "POST",
			form:          url.Values{"id": {"2"}, "csrf_token": {"correct"}},
			userID:        1,
			csrfInSession: "correct",
			mockExpect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectExec("DELETE FROM users WHERE id =").
					WithArgs(2).
					WillReturnResult(pgxmock.NewResult("DELETE", 1))
				mock.ExpectExec("INSERT INTO user_activity_logs").
					WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
					WillReturnResult(pgxmock.NewResult("INSERT", 1))
			},
			expectedStatus: http.StatusFound,
		},
		{
			name:           "MethodNotAllowed",
			method:         "GET",
			form:           url.Values{"id": {"2"}, "csrf_token": {"correct"}},
			userID:         1,
			csrfInSession:  "correct",
			mockExpect:     func(mock pgxmock.PgxPoolIface) {},
			expectedStatus: http.StatusMethodNotAllowed,
		},
		{
			name:           "InvalidCSRF",
			method:         "POST",
			form:           url.Values{"id": {"2"}, "csrf_token": {"wrong"}},
			userID:         1,
			csrfInSession:  "correct",
			mockExpect:     func(mock pgxmock.PgxPoolIface) {},
			expectedStatus: http.StatusForbidden,
		},
		{
			name:           "UserIDMissing",
			method:         "POST",
			form:           url.Values{"id": {""}, "csrf_token": {"correct"}},
			userID:         1,
			csrfInSession:  "correct",
			mockExpect:     func(mock pgxmock.PgxPoolIface) {},
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "UserIDInvalid",
			method:         "POST",
			form:           url.Values{"id": {"abc"}, "csrf_token": {"correct"}},
			userID:         1,
			csrfInSession:  "correct",
			mockExpect:     func(mock pgxmock.PgxPoolIface) {},
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "CannotDeleteYourself",
			method:         "POST",
			form:           url.Values{"id": {"1"}, "csrf_token": {"correct"}},
			userID:         1,
			csrfInSession:  "correct",
			mockExpect:     func(mock pgxmock.PgxPoolIface) {},
			expectedStatus: http.StatusBadRequest,
		},
		{
			name:           "Unauthorized",
			method:         "POST",
			form:           url.Values{"id": {"2"}, "csrf_token": {"correct"}},
			userID:         0, // no session user
			csrfInSession:  "correct",
			mockExpect:     func(mock pgxmock.PgxPoolIface) {},
			expectedStatus: http.StatusUnauthorized,
		},
		{
			name:          "DeleteQueryError",
			method:        "POST",
			form:          url.Values{"id": {"2"}, "csrf_token": {"correct"}},
			userID:        1,
			csrfInSession: "correct",
			mockExpect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectExec("DELETE FROM users WHERE id =").
					WithArgs(2).
					WillReturnError(errors.New("db error"))
			},
			expectedStatus: http.StatusInternalServerError,
		},
		{
			name:          "UserNotFound",
			method:        "POST",
			form:          url.Values{"id": {"2"}, "csrf_token": {"correct"}},
			userID:        1,
			csrfInSession: "correct",
			mockExpect: func(mock pgxmock.PgxPoolIface) {
				mock.ExpectExec("DELETE FROM users WHERE id =").
					WithArgs(2).
					WillReturnResult(pgxmock.NewResult("DELETE", 0))
			},
			expectedStatus: http.StatusNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock, err := db.SetupTestDB()
			if err != nil {
				t.Fatalf("failed to setup mock db: %v", err)
			}
			defer mock.Close()
			app := setupTestApp(t, mock)
			tt.mockExpect(mock)

			req := httptest.NewRequest(tt.method, "/admin/users/delete", strings.NewReader(tt.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			session, _ := app.SessionStore.Get(req, "vulfixx-session")
			if tt.userID != 0 {
				session.Values["user_id"] = tt.userID
				session.Values["is_admin"] = true
			}
			if tt.csrfInSession != "" {
				session.Values["admin_csrf_token"] = tt.csrfInSession
			}
			rr := httptest.NewRecorder()
			_ = session.Save(req, rr)

			req = httptest.NewRequest(tt.method, "/admin/users/delete", strings.NewReader(tt.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, c := range rr.Result().Cookies() {
				req.AddCookie(c)
			}

			rr2 := httptest.NewRecorder()
			app.AdminDeleteUserHandler(rr2, req)

			if rr2.Code != tt.expectedStatus {
				t.Errorf("%s: expected status %d, got %d", tt.name, tt.expectedStatus, rr2.Code)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("%s: unmet expectations: %v", tt.name, err)
			}
		})
	}
}

// Deleting a user must sign out their sessions; a session that still points
// at a deleted user is treated as logged out instead of 500ing every page.
func TestAdminDeleteUser_RevokesSessions(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	app := setupTestApp(t, mock)
	ctx := context.Background()
	app.Redis.Set(ctx, "vulfixx_session:victim-sid", "data", time.Hour)
	app.Redis.ZAdd(ctx, "user_sessions:2", redis.Z{Score: 1, Member: "victim-sid"})

	mock.ExpectExec("DELETE FROM users WHERE id =").WithArgs(2).WillReturnResult(pgxmock.NewResult("DELETE", 1))
	mock.ExpectExec("INSERT INTO user_activity_logs").
		WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))

	form := url.Values{"id": {"2"}, "csrf_token": {"tok"}}
	req := httptest.NewRequest("POST", "/admin/users/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	session, _ := app.SessionStore.Get(req, "vulfixx-session")
	session.Values["user_id"] = 1
	session.Values["is_admin"] = true
	session.Values["admin_csrf_token"] = "tok"
	app.AdminDeleteUserHandler(httptest.NewRecorder(), req)

	if n, _ := app.Redis.Exists(ctx, "vulfixx_session:victim-sid").Result(); n != 0 {
		t.Errorf("deleted user's session still exists")
	}

	// A stale cookie for a deleted user renders the page as logged out.
	mock.ExpectQuery("SELECT onboarding_completed FROM users WHERE id = \\$1").WithArgs(2).WillReturnError(pgx.ErrNoRows)
	req = httptest.NewRequest("GET", "/login", nil)
	setSessionUser(t, app, req, 2, false)
	rr := httptest.NewRecorder()
	app.RenderTemplate(rr, req, "login.html", nil)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 for a deleted user's stale session, got %d", rr.Code)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}
