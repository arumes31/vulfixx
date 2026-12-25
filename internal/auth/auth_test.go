package auth

import (
	"context"
	"cve-tracker/internal/db"
	"cve-tracker/internal/security"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pashagolub/pgxmock/v6"
)

// Emails are stored lowercased and looked up case-insensitively, so legacy
// mixed-case rows keep working and "User@x" cannot register next to "user@x".
func TestEmailCaseInsensitive(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	ctx := context.Background()

	mock.ExpectExec("INSERT INTO users").
		WithArgs("user@example.com", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	if _, err := Register(ctx, " User@Example.COM ", "password123"); err != nil {
		t.Fatalf("register: %v", err)
	}

	hash, _ := HashPassword("password123")
	mock.ExpectQuery(`FROM users WHERE lower\(email\) = \$1`).
		WithArgs("user@example.com", "USER@example.com").
		WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
			AddRow(1, "User@Example.com", hash, true, false, "", false))
	if _, err := Login(ctx, "USER@example.com", "password123"); err != nil {
		t.Fatalf("login with different case: %v", err)
	}

	mock.ExpectExec("INSERT INTO users").
		WithArgs("admin@example.com", pgxmock.AnyArg(), "secret", pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	if err := InitAdmin(ctx, "Admin@Example.com", "adminpass", "secret"); err != nil {
		t.Fatalf("init admin: %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestAuthMock(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	ctx := context.Background()

	// Test Register
	mock.ExpectExec("INSERT INTO users").
		WithArgs("test@example.com", pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))

	token, err := Register(ctx, "test@example.com", "password")
	if err != nil {
		t.Fatalf("Failed to register: %v", err)
	}

	// Test VerifyEmail: the link alone is not enough, a wrong password changes nothing.
	hashedPassword, err := HashPassword("password")
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}
	mock.ExpectQuery("SELECT password_hash FROM users WHERE email_verify_token").
		WithArgs(security.HashToken(token)).
		WillReturnRows(pgxmock.NewRows([]string{"password_hash"}).AddRow(hashedPassword))
	if err := VerifyEmail(ctx, token, "not-the-password"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("VerifyEmail with a wrong password = %v, want ErrWrongPassword", err)
	}
	mock.ExpectQuery("SELECT password_hash FROM users WHERE email_verify_token").
		WithArgs(security.HashToken(token)).
		WillReturnRows(pgxmock.NewRows([]string{"password_hash"}).AddRow(hashedPassword))
	mock.ExpectExec("UPDATE users SET is_email_verified = TRUE").
		WithArgs(security.HashToken(token)).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	if err := VerifyEmail(ctx, token, "password"); err != nil {
		t.Fatalf("Failed to verify email: %v", err)
	}

	// Test Login
	rows := pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
		AddRow(1, "test@example.com", hashedPassword, true, false, "", false)
	mock.ExpectQuery("SELECT id, email, password_hash").
		WithArgs("test@example.com", "test@example.com").
		WillReturnRows(rows)

	user, err := Login(ctx, "test@example.com", "password")
	if err != nil || user.Email != "test@example.com" {
		t.Fatalf("Failed to login or wrong email: %v", err)
	}

	// Test ChangePassword
	mock.ExpectQuery("SELECT password_hash, is_totp_enabled").
		WithArgs(1).
		WillReturnRows(pgxmock.NewRows([]string{"password_hash", "is_totp_enabled", "totp_secret"}).AddRow(hashedPassword, false, ""))
	mock.ExpectExec("UPDATE users SET password_hash").
		WithArgs(pgxmock.AnyArg(), 1).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))

	err = ChangePassword(ctx, 1, "password", "newpassword", nil)
	if err != nil {
		t.Fatalf("Failed to change password: %v", err)
	}

	// Test InitAdmin
	mock.ExpectExec("INSERT INTO users").
		WithArgs("admin@example.com", pgxmock.AnyArg(), "secret", pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))
	err = InitAdmin(ctx, "admin@example.com", "adminpass", "secret")
	if err != nil {
		t.Fatalf("Failed to init admin: %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations in TestAuthMock: %v", err)
	}
}

func TestEmailChangeFlow(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()

	ctx := context.Background()

	// RequestEmailChange
	mock.ExpectExec("INSERT INTO email_change_requests").
		WithArgs(1, "new@example.com", pgxmock.AnyArg(), pgxmock.AnyArg()).
		WillReturnResult(pgxmock.NewResult("INSERT", 1))

	oldToken, newToken, err := RequestEmailChange(ctx, 1, "new@example.com")
	if err != nil {
		t.Fatalf("Failed to request email change: %v", err)
	}

	// ConfirmEmailChange (Old Token)
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT user_id, new_email, old_email_confirmed, new_email_confirmed").
		WithArgs(security.HashToken(oldToken)).
		WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
			AddRow(1, "new@example.com", false, false, security.HashToken(oldToken), security.HashToken(newToken)))
	mock.ExpectExec("UPDATE email_change_requests SET old_email_confirmed = TRUE").
		WithArgs(1).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectCommit()

	confirmed, email, uid, err := ConfirmEmailChange(ctx, oldToken)
	_ = email
	if err != nil || confirmed || uid != 1 {
		t.Fatalf("Failed first confirmation: %v, %v, %d", err, confirmed, uid)
	}

	// ConfirmEmailChange (New Token)
	mock.ExpectBegin()
	mock.ExpectQuery("SELECT user_id, new_email, old_email_confirmed, new_email_confirmed").
		WithArgs(security.HashToken(newToken)).
		WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
			AddRow(1, "new@example.com", true, false, security.HashToken(oldToken), security.HashToken(newToken)))
	mock.ExpectExec("UPDATE email_change_requests SET new_email_confirmed = TRUE").
		WithArgs(1).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectExec("UPDATE users SET email = \\$1").
		WithArgs("new@example.com", 1).
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	mock.ExpectExec("DELETE FROM email_change_requests").
		WithArgs(1).
		WillReturnResult(pgxmock.NewResult("DELETE", 1))
	mock.ExpectCommit()

	confirmed, email, uid, err = ConfirmEmailChange(ctx, newToken)
	_ = uid
	if err != nil || !confirmed || email != "new@example.com" {
		t.Fatalf("Failed final confirmation: %v, %v, %s", err, confirmed, email)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations in TestEmailChangeFlow: %v", err)
	}
}

func TestAuthErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("RegisterDBFail", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectExec("INSERT INTO users").WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).WillReturnError(errors.New("db fail"))
		_, err := Register(ctx, "fail@example.com", "password123")
		// Only a duplicate email is a conflict; anything else is a real failure.
		if err == nil || errors.Is(err, ErrConflict) {
			t.Errorf("expected a non-conflict error on register db fail, got %v", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet expectations: %v", err)
		}
	})

	t.Run("RegisterDuplicate", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectExec("INSERT INTO users").WithArgs(pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg(), pgxmock.AnyArg()).
			WillReturnError(&pgconn.PgError{Code: "23505"})
		if _, err := Register(ctx, "dup@example.com", "password123"); !errors.Is(err, ErrConflict) {
			t.Errorf("expected ErrConflict on unique violation, got %v", err)
		}
	})

	t.Run("VerifyEmailInvalidToken", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectQuery("SELECT password_hash FROM users").WithArgs(security.HashToken("bad")).WillReturnError(pgx.ErrNoRows)
		err := VerifyEmail(ctx, "bad", "password")
		if err == nil || err.Error() != "invalid or expired token" {
			t.Errorf("expected invalid token error, got %v", err)
		}
	})

	t.Run("LoginUserNotFound", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectQuery("SELECT id, email").WithArgs("none@example.com", "none@example.com").WillReturnError(errors.New("not found"))
		_, err := Login(ctx, "none@example.com", "pass")
		if err == nil || err.Error() != "invalid credentials" {
			t.Errorf("expected invalid credentials error, got %v", err)
		}
	})

	t.Run("LoginWrongPassword", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		hashedPassword, err := HashPassword("password")
		if err != nil {
			t.Fatalf("failed to hash password: %v", err)
		}
		mock.ExpectQuery("SELECT id, email").WithArgs("test@example.com", "test@example.com").
			WillReturnRows(pgxmock.NewRows([]string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}).
				AddRow(1, "test@example.com", hashedPassword, true, false, "", false))
		_, err = Login(ctx, "test@example.com", "wrong")
		if err == nil || err.Error() != "invalid credentials" {
			t.Errorf("expected invalid credentials for wrong pass, got %v", err)
		}
	})

	t.Run("InitAdminMissingTOTP", func(t *testing.T) {
		err := InitAdmin(ctx, "admin@test.com", "pass", "")
		if err == nil || err.Error() != "ADMIN_TOTP_SECRET is required for admin initialization" {
			t.Errorf("expected missing totp secret error, got %v", err)
		}
	})

	t.Run("ChangePasswordUserNotFound", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectQuery("SELECT password_hash").WithArgs(99).WillReturnError(errors.New("not found"))
		err := ChangePassword(ctx, 99, "old", "new", nil)
		if err == nil || err.Error() != "user not found" {
			t.Errorf("expected user not found error, got %v", err)
		}
	})

	t.Run("ChangePasswordWrongCurrent", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		hashedPassword, err := HashPassword("password")
		if err != nil {
			t.Fatalf("failed to hash password: %v", err)
		}
		mock.ExpectQuery("SELECT password_hash").WithArgs(1).
			WillReturnRows(pgxmock.NewRows([]string{"password_hash", "is_totp_enabled", "totp_secret"}).AddRow(hashedPassword, false, ""))
		err = ChangePassword(ctx, 1, "wrong", "new", nil)
		if err == nil || err.Error() != "invalid current password" {
			t.Errorf("expected invalid current pass error, got %v", err)
		}
	})

	t.Run("ChangePasswordInvalidTOTP", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		hashedPassword, err := HashPassword("password")
		if err != nil {
			t.Fatalf("failed to hash password: %v", err)
		}
		mock.ExpectQuery("SELECT password_hash").WithArgs(1).
			WillReturnRows(pgxmock.NewRows([]string{"password_hash", "is_totp_enabled", "totp_secret"}).AddRow(hashedPassword, true, "JBSWY3DPEHPK3PXP"))
		err = ChangePassword(ctx, 1, "password", "newpassword", func(string) (bool, error) { return false, nil })
		if err == nil || err.Error() != "invalid TOTP code" {
			t.Errorf("expected invalid TOTP error, got %v", err)
		}
	})

	t.Run("ChangePasswordTOTPEnabledNilVerifierFailsClosed", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		hashedPassword, err := HashPassword("password")
		if err != nil {
			t.Fatalf("failed to hash password: %v", err)
		}
		mock.ExpectQuery("SELECT password_hash").WithArgs(1).
			WillReturnRows(pgxmock.NewRows([]string{"password_hash", "is_totp_enabled", "totp_secret"}).AddRow(hashedPassword, true, "JBSWY3DPEHPK3PXP"))
		err = ChangePassword(ctx, 1, "password", "newpassword", nil)
		if err == nil || err.Error() != "invalid TOTP code" {
			t.Errorf("expected invalid TOTP error, got %v", err)
		}
	})

	t.Run("ChangePasswordTOTPVerifierError", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		hashedPassword, err := HashPassword("password")
		if err != nil {
			t.Fatalf("failed to hash password: %v", err)
		}
		mock.ExpectQuery("SELECT password_hash").WithArgs(1).
			WillReturnRows(pgxmock.NewRows([]string{"password_hash", "is_totp_enabled", "totp_secret"}).AddRow(hashedPassword, true, "JBSWY3DPEHPK3PXP"))
		storeErr := errors.New("store down")
		err = ChangePassword(ctx, 1, "password", "newpassword", func(secret string) (bool, error) {
			if secret != "JBSWY3DPEHPK3PXP" {
				t.Errorf("verifier got unexpected secret %q", secret)
			}
			return false, storeErr
		})
		if !errors.Is(err, storeErr) {
			t.Errorf("expected verifier error to propagate, got %v", err)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("password must not be updated: %v", err)
		}
	})

	t.Run("ChangePasswordShortNewPassword", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		hashedPassword, err := HashPassword("password")
		if err != nil {
			t.Fatalf("failed to hash password: %v", err)
		}
		mock.ExpectQuery("SELECT password_hash").WithArgs(1).
			WillReturnRows(pgxmock.NewRows([]string{"password_hash", "is_totp_enabled", "totp_secret"}).AddRow(hashedPassword, false, ""))
		err = ChangePassword(ctx, 1, "password", "short", nil)
		if err == nil || err.Error() != "password must be at least 8 characters long" {
			t.Errorf("expected short password error, got %v", err)
		}
	})

	t.Run("InitAdminEmpty", func(t *testing.T) {
		err := InitAdmin(ctx, "", "", "")
		if err != nil {
			t.Errorf("expected no error for empty admin config, got %v", err)
		}
	})
}

func TestConfirmEmailChangeMore(t *testing.T) {
	ctx := context.Background()

	t.Run("TxBeginFail", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectBegin().WillReturnError(errors.New("begin fail"))
		_, _, _, err := ConfirmEmailChange(ctx, "token")
		if err == nil {
			t.Error("expected error on begin fail")
		}
	})

	t.Run("DeterminationOfToken", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectBegin()
		// Test using new_email_token instead of old
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("newtok")).
			WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
				AddRow(1, "new@test.com", false, false, security.HashToken("oldtok"), security.HashToken("newtok")))
		mock.ExpectExec("UPDATE email_change_requests SET new_email_confirmed = TRUE").
			WithArgs(1).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectCommit()

		confirmed, _, _, err := ConfirmEmailChange(ctx, "newtok")
		if err != nil || confirmed {
			t.Errorf("expected no error and not fully confirmed, got %v, %v", err, confirmed)
		}
	})

	t.Run("ExecFail", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("tok")).
			WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
				AddRow(1, "new@test.com", false, false, security.HashToken("tok"), security.HashToken("other")))
		mock.ExpectExec("UPDATE email_change_requests").WithArgs(1).WillReturnError(errors.New("exec fail"))
		mock.ExpectRollback()
		_, _, _, err := ConfirmEmailChange(ctx, "tok")
		if err == nil || err.Error() != "exec fail" {
			t.Errorf("expected exec fail, got %v", err)
		}
	})

	t.Run("TokenNotFound", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("bad")).WillReturnError(errors.New("no row"))
		mock.ExpectRollback()
		_, _, _, err := ConfirmEmailChange(ctx, "bad")
		if err == nil {
			t.Error("expected error on token not found")
		}
	})

	t.Run("CommitFail", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("tok")).
			WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
				AddRow(1, "new@test.com", false, false, security.HashToken("tok"), security.HashToken("other")))
		mock.ExpectExec("UPDATE email_change_requests").WithArgs(1).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectCommit().WillReturnError(errors.New("commit fail"))
		mock.ExpectRollback()
		_, _, _, err := ConfirmEmailChange(ctx, "tok")
		if err == nil || err.Error() != "commit fail" {
			t.Errorf("expected commit fail, got %v", err)
		}
	})

	t.Run("FinalUpdateFail", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("tok")).
			WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
				AddRow(1, "new@test.com", true, false, security.HashToken("other"), security.HashToken("tok")))
		mock.ExpectExec("UPDATE email_change_requests SET new_email_confirmed = TRUE").WithArgs(1).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("UPDATE users SET email = \\$1").WithArgs("new@test.com", 1).WillReturnError(errors.New("update user fail"))
		mock.ExpectRollback()
		_, _, _, err := ConfirmEmailChange(ctx, "tok")
		if err == nil || err.Error() != "update user fail" {
			t.Errorf("expected update user fail, got %v", err)
		}
	})

	t.Run("FinalDeleteFail", func(t *testing.T) {
		mock, _ := db.SetupTestDB()
		defer mock.Close()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("tok")).
			WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
				AddRow(1, "new@test.com", true, false, security.HashToken("other"), security.HashToken("tok")))
		mock.ExpectExec("UPDATE email_change_requests SET new_email_confirmed = TRUE").WithArgs(1).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("UPDATE users SET email = \\$1").WithArgs("new@test.com", 1).WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("DELETE FROM email_change_requests").WithArgs(1).WillReturnError(errors.New("delete request fail"))
		mock.ExpectRollback()
		_, _, _, err := ConfirmEmailChange(ctx, "tok")
		if err == nil || err.Error() != "delete request fail" {
			t.Errorf("expected delete request fail, got %v", err)
		}
	})
}

func TestExtraCoverage(t *testing.T) {
	ctx := context.Background()

	t.Run("ConfirmEmailChange_ElseBranchExecFail", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("setup test db: %v", err)
		}
		defer mock.Close()
		mock.ExpectBegin()
		// token="newtok", old_email_token="oldtok" => isOldToken=false
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("newtok")).
			WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
				AddRow(1, "new@test.com", false, false, security.HashToken("oldtok"), security.HashToken("newtok")))
		mock.ExpectExec("UPDATE email_change_requests SET new_email_confirmed = TRUE").
			WithArgs(1).
			WillReturnError(errors.New("else exec fail"))
		mock.ExpectRollback()
		_, _, _, err = ConfirmEmailChange(ctx, "newtok")
		if err == nil || err.Error() != "else exec fail" {
			t.Errorf("expected else exec fail, got %v", err)
		}
	})

	t.Run("ConfirmEmailChange_FinalUpdateFail_isOldToken", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("setup test db: %v", err)
		}
		defer mock.Close()
		mock.ExpectBegin()
		// token="oldtok", old_email_token="oldtok" => isOldToken=true
		// new_email_confirmed=true in DB so it enters final block
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("oldtok")).
			WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
				AddRow(1, "new@test.com", false, true, security.HashToken("oldtok"), security.HashToken("newtok")))
		mock.ExpectExec("UPDATE email_change_requests SET old_email_confirmed = TRUE").
			WithArgs(1).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("UPDATE users SET email = \\$1").
			WithArgs("new@test.com", 1).
			WillReturnError(errors.New("update user fail"))
		mock.ExpectRollback()
		_, _, _, err = ConfirmEmailChange(ctx, "oldtok")
		if err == nil || err.Error() != "update user fail" {
			t.Errorf("expected update user fail, got %v", err)
		}
	})

	t.Run("ConfirmEmailChange_FinalDeleteFail_isOldToken", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("setup test db: %v", err)
		}
		defer mock.Close()
		mock.ExpectBegin()
		// token="oldtok", old_email_token="oldtok" => isOldToken=true
		// new_email_confirmed=true in DB so it enters final block
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("oldtok")).
			WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
				AddRow(1, "new@test.com", false, true, security.HashToken("oldtok"), security.HashToken("newtok")))
		mock.ExpectExec("UPDATE email_change_requests SET old_email_confirmed = TRUE").
			WithArgs(1).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("UPDATE users SET email = \\$1").
			WithArgs("new@test.com", 1).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("DELETE FROM email_change_requests").
			WithArgs(1).
			WillReturnError(errors.New("delete request fail"))
		mock.ExpectRollback()
		_, _, _, err = ConfirmEmailChange(ctx, "oldtok")
		if err == nil || err.Error() != "delete request fail" {
			t.Errorf("expected delete request fail, got %v", err)
		}
	})

	t.Run("ConfirmEmailChange_CommitFail_isOldToken", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("setup test db: %v", err)
		}
		defer mock.Close()
		mock.ExpectBegin()
		mock.ExpectQuery("SELECT user_id").WithArgs(security.HashToken("oldtok")).
			WillReturnRows(pgxmock.NewRows([]string{"user_id", "new_email", "old_email_confirmed", "new_email_confirmed", "old_email_token", "new_email_token"}).
				AddRow(1, "new@test.com", true, true, security.HashToken("oldtok"), security.HashToken("newtok")))
		// isOldToken=true. It will call UPDATE email_change_requests.
		mock.ExpectExec("UPDATE email_change_requests SET old_email_confirmed = TRUE").
			WithArgs(1).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		// oldConfirmed && newConfirmed is true.
		mock.ExpectExec("UPDATE users SET email = \\$1").
			WithArgs("new@test.com", 1).
			WillReturnResult(pgxmock.NewResult("UPDATE", 1))
		mock.ExpectExec("DELETE FROM email_change_requests").
			WithArgs(1).
			WillReturnResult(pgxmock.NewResult("DELETE", 1))
		mock.ExpectCommit().WillReturnError(errors.New("commit fail"))
		mock.ExpectRollback()
		_, _, _, err = ConfirmEmailChange(ctx, "oldtok")
		if err == nil || err.Error() != "commit fail" {
			t.Errorf("expected commit fail, got %v", err)
		}
	})

	t.Run("ChangePassword_FinalExecFail", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("setup test db: %v", err)
		}
		defer mock.Close()
		// Mock initial query
		realHash, err := HashPassword("password")
		if err != nil {
			t.Fatalf("failed to hash password: %v", err)
		}
		mock.ExpectQuery("SELECT password_hash").WithArgs(1).
			WillReturnRows(pgxmock.NewRows([]string{"password_hash", "is_totp_enabled", "totp_secret"}).AddRow(realHash, false, ""))
		// Mock final exec fail
		mock.ExpectExec("UPDATE users SET password_hash").
			WithArgs(pgxmock.AnyArg(), 1).
			WillReturnError(errors.New("update pass fail"))
		err = ChangePassword(ctx, 1, "password", "newpassword", nil)
		if err == nil || err.Error() != "update pass fail" {
			t.Errorf("expected update pass fail, got %v", err)
		}
	})

	t.Run("InitAdmin_DBFail", func(t *testing.T) {
		mock, err := db.SetupTestDB()
		if err != nil {
			t.Fatalf("setup test db: %v", err)
		}
		defer mock.Close()
		mock.ExpectExec("INSERT INTO users").
			WithArgs("admin@test.com", pgxmock.AnyArg(), "secret", pgxmock.AnyArg(), pgxmock.AnyArg()).
			WillReturnError(errors.New("init admin db fail"))
		err = InitAdmin(ctx, "admin@test.com", "password", "secret")
		if err == nil || err.Error() != "init admin db fail" {
			t.Errorf("expected init admin db fail, got %v", err)
		}
	})
}

// Two accounts that differ only by case (left by migration 00006): the lookup
// must prefer the exact-case row instead of scanning an arbitrary one. The
// ordering itself was checked against Postgres; here the query and args are pinned.
func TestLogin_CaseDuplicateRowsPreferExactMatch(t *testing.T) {
	mock, err := db.SetupTestDB()
	if err != nil {
		t.Fatalf("failed to setup mock db: %v", err)
	}
	defer mock.Close()
	ctx := context.Background()
	hash, _ := HashPassword("pw")
	cols := []string{"id", "email", "password_hash", "is_email_verified", "is_totp_enabled", "totp_secret", "is_admin"}

	mock.ExpectQuery(`WHERE lower\(email\) = \$1 ORDER BY \(email = \$2\) DESC, id LIMIT 1`).
		WithArgs("bob@example.com", "Bob@Example.com").
		WillReturnRows(pgxmock.NewRows(cols).AddRow(2, "Bob@Example.com", hash, true, false, "", false))
	user, err := Login(ctx, " Bob@Example.com ", "pw")
	if err != nil || user.ID != 2 {
		t.Fatalf("login = %+v, %v; want the exact-case account 2", user, err)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
}
