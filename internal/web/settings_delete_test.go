package web

import (
	"cve-tracker/internal/auth"
	"cve-tracker/internal/db"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/sessions"
	"github.com/pashagolub/pgxmock/v6"
)

type failingSessionStore struct {
	sessions.Store
}

func (s *failingSessionStore) Get(r *http.Request, name string) (*sessions.Session, error) {
	session, err := s.Store.Get(r, name)
	if session != nil {
		newSession := sessions.NewSession(s, name)
		newSession.Values = session.Values
		newSession.Options = session.Options
		newSession.IsNew = session.IsNew
		return newSession, err
	}
	return session, err
}

func (s *failingSessionStore) New(r *http.Request, name string) (*sessions.Session, error) {
	session, err := s.Store.New(r, name)
	if session != nil {
		newSession := sessions.NewSession(s, name)
		newSession.Values = session.Values
		newSession.Options = session.Options
		newSession.IsNew = session.IsNew
		return newSession, err
	}
	return session, err
}

func (s *failingSessionStore) Save(r *http.Request, w http.ResponseWriter, session *sessions.Session) error {
	return fmt.Errorf("session save error")
}

func TestDeleteAccountHandler(t *testing.T) {
	t.Run("Unauthenticated", func(t *testing.T) {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatalf("failed to create mock pool: %v", err)
		}
		defer mock.Close()
		app := setupTestApp(t, mock)

		req := httptest.NewRequest("POST", "/settings/delete", nil)
		rr := httptest.NewRecorder()
		app.DeleteAccountHandler(rr, req)

		if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/login" {
			t.Errorf("expected redirect to /login, got %d and location %s", rr.Code, rr.Header().Get("Location"))
		}
	})

	t.Run("InvalidMethod", func(t *testing.T) {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatalf("failed to create mock pool: %v", err)
		}
		defer mock.Close()
		app := setupTestApp(t, mock)

		req := httptest.NewRequest("GET", "/settings/delete", nil)
		setSessionUser(t, app, req, 1, false)
		rr := httptest.NewRecorder()
		app.DeleteAccountHandler(rr, req)

		if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/settings" {
			t.Errorf("expected redirect to /settings, got %d and location %s", rr.Code, rr.Header().Get("Location"))
		}
	})

	t.Run("UserNotFound", func(t *testing.T) {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatalf("failed to create mock pool: %v", err)
		}
		defer mock.Close()
		app := setupTestApp(t, mock)

		userID := 1
		req := httptest.NewRequest("POST", "/settings/delete", nil)
		setSessionUser(t, app, req, userID, false)

		mock.ExpectQuery("SELECT email FROM users WHERE id = \\$1").
			WithArgs(userID).
			WillReturnError(fmt.Errorf("not found"))

		rr := httptest.NewRecorder()
		app.DeleteAccountHandler(rr, req)

		if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/login" {
			t.Errorf("expected redirect to /login, got %d and location %s", rr.Code, rr.Header().Get("Location"))
		}
	})

	t.Run("InvalidPassword", func(t *testing.T) {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatalf("failed to create mock pool: %v", err)
		}
		defer mock.Close()

		oldPool := db.WebPool
		db.WebPool = mock
		defer func() { db.WebPool = oldPool }()

		app := setupTestApp(t, mock)

		userID := 1
		form := url.Values{"password": {"wrong"}}
		req := httptest.NewRequest("POST", "/settings/delete", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		setSessionUser(t, app, req, userID, false)

		mock.ExpectQuery("SELECT email FROM users WHERE id = \\$1").
			WithArgs(userID).
			WillReturnRows(pgxmock.NewRows([]string{"email"}).AddRow("user@example.com"))

		hashedPassword, _ := auth.HashPassword("correct")
		mock.ExpectQuery("SELECT id, email, password_hash, is_email_verified, is_totp_enabled, COALESCE\\(totp_secret, ''\\), is_admin FROM users WHERE lower\\(email\\) = \\$1").
			WithArgs("user@example.com", "user@example.com").
			WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
				AddRow(userID, "user@example.com", hashedPassword, true, false, "", false))

		expectBaseQueries(mock, userID)

		rr := httptest.NewRecorder()
		app.DeleteAccountHandler(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 OK, got %d", rr.Code)
		}
		if !strings.Contains(rr.Body.String(), "Invalid password") {
			t.Errorf("expected 'Invalid password' error in body")
		}
	})

	t.Run("DeleteDBError", func(t *testing.T) {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatalf("failed to create mock pool: %v", err)
		}
		defer mock.Close()

		oldPool := db.WebPool
		db.WebPool = mock
		defer func() { db.WebPool = oldPool }()

		app := setupTestApp(t, mock)

		userID := 1
		form := url.Values{"password": {"password"}}
		req := httptest.NewRequest("POST", "/settings/delete", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		setSessionUser(t, app, req, userID, false)

		hashedPassword, _ := auth.HashPassword("password")

		mock.ExpectQuery("SELECT email FROM users WHERE id = \\$1").
			WithArgs(userID).
			WillReturnRows(pgxmock.NewRows([]string{"email"}).AddRow("user@example.com"))

		mock.ExpectQuery("SELECT id, email, password_hash, is_email_verified, is_totp_enabled, COALESCE\\(totp_secret, ''\\), is_admin FROM users WHERE lower\\(email\\) = \\$1").
			WithArgs("user@example.com", "user@example.com").
			WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
				AddRow(userID, "user@example.com", hashedPassword, true, false, "", false))

		expectDeleteUser(mock, userID, false, 0, fmt.Errorf("db error"))

		rr := httptest.NewRecorder()
		app.DeleteAccountHandler(rr, req)

		if rr.Code != http.StatusInternalServerError {
			t.Errorf("expected 500, got %d", rr.Code)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	t.Run("Success", func(t *testing.T) {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatalf("failed to create mock pool: %v", err)
		}
		defer mock.Close()

		oldPool := db.WebPool
		db.WebPool = mock
		defer func() { db.WebPool = oldPool }()

		app := setupTestApp(t, mock)

		userID := 1
		password := "correct_password"
		form := url.Values{"password": {password}}
		req := httptest.NewRequest("POST", "/settings/delete", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		setSessionUser(t, app, req, userID, false)

		hashedPassword, _ := auth.HashPassword(password)

		mock.ExpectQuery("SELECT email FROM users WHERE id = \\$1").
			WithArgs(userID).
			WillReturnRows(pgxmock.NewRows([]string{"email"}).AddRow("user@example.com"))

		mock.ExpectQuery("SELECT id, email, password_hash, is_email_verified, is_totp_enabled, COALESCE\\(totp_secret, ''\\), is_admin FROM users WHERE lower\\(email\\) = \\$1").
			WithArgs("user@example.com", "user@example.com").
			WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
				AddRow(userID, "user@example.com", hashedPassword, true, false, "", false))

		expectDeleteUser(mock, userID, false, 1, nil)

		rr := httptest.NewRecorder()
		app.DeleteAccountHandler(rr, req)

		if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/register" {
			t.Errorf("expected redirect to /register, got %d and location %s", rr.Code, rr.Header().Get("Location"))
		}

		found := false
		for _, cookie := range rr.Result().Cookies() {
			if cookie.Name == "vulfixx-session" && cookie.MaxAge < 0 {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected session cookie to be cleared (MaxAge < 0)")
		}

		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	t.Run("SessionSaveError", func(t *testing.T) {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatalf("failed to create mock pool: %v", err)
		}
		defer mock.Close()

		oldPool := db.WebPool
		db.WebPool = mock
		defer func() { db.WebPool = oldPool }()

		app := setupTestApp(t, mock)

		userID := 1
		password := "correct_password"
		form := url.Values{"password": {password}}
		req := httptest.NewRequest("POST", "/settings/delete", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		setSessionUser(t, app, req, userID, false)

		// Inject failing session store after session is set
		app.SessionStore = &failingSessionStore{app.SessionStore}

		hashedPassword, _ := auth.HashPassword(password)

		mock.ExpectQuery("SELECT email FROM users WHERE id = \\$1").
			WithArgs(userID).
			WillReturnRows(pgxmock.NewRows([]string{"email"}).AddRow("user@example.com"))

		mock.ExpectQuery("SELECT id, email, password_hash, is_email_verified, is_totp_enabled, COALESCE\\(totp_secret, ''\\), is_admin FROM users WHERE lower\\(email\\) = \\$1").
			WithArgs("user@example.com", "user@example.com").
			WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
				AddRow(userID, "user@example.com", hashedPassword, true, false, "", false))

		expectDeleteUser(mock, userID, false, 1, nil)

		rr := httptest.NewRecorder()
		app.DeleteAccountHandler(rr, req)

		// Handler still redirects even if session save fails (it only logs)
		if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/register" {
			t.Errorf("expected redirect to /register, got %d and location %s", rr.Code, rr.Header().Get("Location"))
		}
	})

	t.Run("EmptyPassword", func(t *testing.T) {
		mock, err := pgxmock.NewPool()
		if err != nil {
			t.Fatalf("failed to create mock pool: %v", err)
		}
		defer mock.Close()

		oldPool := db.WebPool
		db.WebPool = mock
		defer func() { db.WebPool = oldPool }()

		app := setupTestApp(t, mock)

		userID := 1
		form := url.Values{"password": {""}}
		req := httptest.NewRequest("POST", "/settings/delete", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		setSessionUser(t, app, req, userID, false)

		mock.ExpectQuery("SELECT email FROM users WHERE id = \\$1").
			WithArgs(userID).
			WillReturnRows(pgxmock.NewRows([]string{"email"}).AddRow("user@example.com"))

		// auth.Login will fail because password is empty
		mock.ExpectQuery("SELECT id, email, password_hash, is_email_verified, is_totp_enabled, COALESCE\\(totp_secret, ''\\), is_admin FROM users WHERE lower\\(email\\) = \\$1").
			WithArgs("user@example.com", "user@example.com").
			WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
				AddRow(userID, "user@example.com", "somehash", true, false, "", false))

		expectBaseQueries(mock, userID)

		rr := httptest.NewRecorder()
		app.DeleteAccountHandler(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("expected 200 OK, got %d", rr.Code)
		}
		if !strings.Contains(rr.Body.String(), "Invalid password") {
			t.Errorf("expected 'Invalid password' error in body")
		}
	})
}

// expectDeleteUser sets up the statements App.deleteUser runs. deleted is the
// row count of the user delete; delErr makes that delete fail instead.
func expectDeleteUser(mock pgxmock.PgxPoolIface, userID int, keepAdmins bool, deleted int64, delErr error) {
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT COALESCE\\(array_agg\\(team_id\\)").WithArgs(userID).
		WillReturnRows(pgxmock.NewRows([]string{"team_ids"}).AddRow([]int32{7}))
	mock.ExpectExec("SELECT 1 FROM teams WHERE id = ANY\\(\\$1\\) ORDER BY id FOR UPDATE").WithArgs([]int32{7}).WillReturnResult(pgxmock.NewResult("SELECT", 1))
	mock.ExpectExec("UPDATE assets SET user_id = NULL").WithArgs(userID, keepAdmins).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	del := mock.ExpectExec("DELETE FROM users WHERE id =").WithArgs(userID, keepAdmins)
	if delErr != nil {
		del.WillReturnError(delErr)
		mock.ExpectRollback()
		return
	}
	del.WillReturnResult(pgxmock.NewResult("DELETE", deleted))
	if deleted == 0 {
		mock.ExpectRollback()
		return
	}
	mock.ExpectExec("DELETE FROM teams").WithArgs([]int32{7}).WillReturnResult(pgxmock.NewResult("DELETE", 0))
	mock.ExpectExec("UPDATE team_members m SET role = 'owner'").WithArgs([]int32{7}).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()
}
