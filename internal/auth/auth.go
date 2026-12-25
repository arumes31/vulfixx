package auth

import (
	"context"
	"crypto/rand"
	"cve-tracker/internal/db"
	"cve-tracker/internal/models"
	"cve-tracker/internal/security"
	"encoding/hex"
	"errors"
	"fmt"

	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const MinPasswordLength = 8

var (
	randRead                 = rand.Read
	argon2idGeneratePassword = hashPasswordArgon2id

	ErrConflict      = errors.New("unable to create account")
	ErrWrongPassword = errors.New("wrong password")
)

func HashPassword(password string) (string, error) {
	return argon2idGeneratePassword(password)
}

// dummyHash is a pre-computed valid argon2id hash of a dummy string.
// This prevents email enumeration via timing attacks when a user is not found,
// while avoiding runtime initialization panics.
var dummyHash = "$argon2id$v=19$m=65536,t=3,p=4$X4fUoUhti1NYpyJWO4K5EQ$eMu2NZT+fjCsjS5+1+DQhG+nJT+wS1ZLXDaZjEvT0d0"

func GenerateToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := randRead(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

// NormalizeEmail is the canonical form emails are stored and looked up in.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func Register(ctx context.Context, email, password string) (string, error) {
	email = NormalizeEmail(email)
	if len(password) < MinPasswordLength {
		return "", errors.New("password must be at least 8 characters long")
	}
	hashedPassword, err := HashPassword(password)
	if err != nil {
		return "", err
	}

	token, err := GenerateToken()
	if err != nil {
		return "", err
	}

	rssToken, err := GenerateToken()
	if err != nil {
		return "", err
	}

	// An unverified row is taken over by the newest registration: otherwise anyone
	// could park an unverified account on someone else's address and the real
	// owner (the only one who receives the mail) could never register.
	res, err := db.WebPool.Exec(ctx, `INSERT INTO users (email, password_hash, email_verify_token, rss_feed_token, rss_feed_token_hash) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash, email_verify_token = EXCLUDED.email_verify_token, created_at = NOW(), last_verification_resend_at = NULL
		WHERE users.is_email_verified = FALSE`, email, hashedPassword, security.HashToken(token), security.SealSecret(rssToken), security.HashToken(rssToken))
	if err == nil && res.RowsAffected() == 0 {
		return "", ErrConflict
	}
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
			return "", ErrConflict
		}
		slog.Error("Registration error", "email", security.MaskEmail(email), "error", err)
		return "", err
	}
	return token, nil
}

// VerifyEmail verifies the account a mailed link belongs to. It needs the account's
// password as well: anyone can register someone else's address (see Register), and the
// owner of the mailbox must not activate an account whose password they did not choose.
func VerifyEmail(ctx context.Context, token, password string) error {
	// A link is valid for 7 days from when it was issued (registration or last resend).
	const validLink = " WHERE email_verify_token = $1 AND COALESCE(last_verification_resend_at, created_at) > NOW() - INTERVAL '7 days'"
	tokenHash := security.HashToken(token)
	var hash string
	err := db.WebPool.QueryRow(ctx, "SELECT password_hash FROM users"+validLink, tokenHash).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("invalid or expired token")
	}
	if err != nil {
		return err
	}
	if ok, err := verifyPasswordArgon2id(hash, password); !ok || err != nil {
		return ErrWrongPassword
	}
	// A registration since the check above has replaced the token, so this matches no row then.
	res, err := db.WebPool.Exec(ctx, "UPDATE users SET is_email_verified = TRUE, email_verify_token = NULL"+validLink, tokenHash)
	if err != nil {
		return err
	}
	if res.RowsAffected() == 0 {
		return errors.New("invalid or expired token")
	}
	return nil
}

// userByEmailOrder picks one row when emails differ only by case (accounts
// migration 00006 could not merge): the exact-case match wins, then the oldest.
const userByEmailOrder = "WHERE lower(email) = $1 ORDER BY (email = $2) DESC, id LIMIT 1"

// ResendVerificationToken rotates the verification token and returns
// (userID, newToken, oldToken, oldLastResend, error). oldToken is the stored hash. The caller passes userID
// and the old* values to RollbackResend if the downstream email send fails.
func ResendVerificationToken(ctx context.Context, email string) (int, string, string, *time.Time, error) {
	typed := strings.TrimSpace(email)
	email = NormalizeEmail(email)
	tx, err := db.WebPool.Begin(ctx)
	if err != nil {
		return 0, "", "", nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID int
	var isVerified bool
	var resendCount int
	var lastResend *time.Time
	var oldToken *string

	genericMsg := "If this email is registered and unverified, a new verification link will be sent."

	err = tx.QueryRow(ctx, "SELECT id, is_email_verified, verification_resend_count, last_verification_resend_at, email_verify_token FROM users "+userByEmailOrder+" FOR UPDATE", email, typed).
		Scan(&userID, &isVerified, &resendCount, &lastResend, &oldToken)
	if err != nil {
		return 0, "", "", nil, errors.New(genericMsg)
	}

	if isVerified {
		return 0, "", "", nil, errors.New(genericMsg)
	}

	if lastResend != nil {
		// Progressive backoff: 10m + (count * 20m)
		waitTime := 10*time.Minute + time.Duration(resendCount)*20*time.Minute
		if time.Since(*lastResend) < waitTime {
			return 0, "", "", nil, errors.New(genericMsg)
		}
	}

	newToken, err := GenerateToken()
	if err != nil {
		slog.Error("Error generating token for resend", "email", security.MaskEmail(email), "error", err)
		return 0, "", "", nil, errors.New(genericMsg)
	}

	_, err = tx.Exec(ctx, `
		UPDATE users 
		SET email_verify_token = $1, 
		    verification_resend_count = verification_resend_count + 1, 
		    last_verification_resend_at = CURRENT_TIMESTAMP 
		WHERE id = $2
	`, security.HashToken(newToken), userID)
	if err != nil {
		slog.Error("Error updating verification token", "email", security.MaskEmail(email), "error", err)
		return 0, "", "", nil, errors.New(genericMsg)
	}

	if err = tx.Commit(ctx); err != nil {
		slog.Error("Error committing resend transaction", "email", security.MaskEmail(email), "error", err)
		return 0, "", "", nil, errors.New(genericMsg)
	}

	prevToken := ""
	if oldToken != nil {
		prevToken = *oldToken
	}
	return userID, newToken, prevToken, lastResend, nil
}

// RollbackResend atomically restores the previous email_verify_token, resend count,
// and last_verification_resend_at so the prior verification link remains valid.
func RollbackResend(ctx context.Context, userID int, oldToken string, oldLastResend *time.Time) error {
	_, err := db.WebPool.Exec(ctx, `
		UPDATE users 
		SET email_verify_token = $2,
		    verification_resend_count = GREATEST(0, verification_resend_count - 1),
		    last_verification_resend_at = $3
		WHERE id = $1 AND is_email_verified = FALSE
	`, userID, oldToken, oldLastResend)
	return err
}

func Login(ctx context.Context, email, password string) (*models.User, error) {
	var user models.User
	var targetHash string

	// Make sure we scan all relevant fields needed
	err := db.WebPool.QueryRow(ctx, "SELECT id, email, password_hash, is_email_verified, is_totp_enabled, COALESCE(totp_secret, ''), is_admin FROM users "+userByEmailOrder, NormalizeEmail(email), strings.TrimSpace(email)).
		Scan(&user.ID, &user.Email, &user.PasswordHash, &user.IsEmailVerified, &user.IsTOTPEnabled, &user.TOTPSecret, &user.IsAdmin)

	if err != nil {
		// User not found, use dummy hash to keep timing consistent
		targetHash = dummyHash
	} else {
		targetHash = user.PasswordHash
		user.TOTPSecret = security.OpenSecret(user.TOTPSecret)
	}

	// Always perform the comparison to prevent timing side-channels
	matched, errVer := verifyPasswordArgon2id(targetHash, password)
	var cmpErr error
	if !matched || errVer != nil {
		cmpErr = errors.New("invalid credentials")
	}

	if err != nil || cmpErr != nil {
		return nil, errors.New("invalid credentials")
	}

	return &user, nil
}

// InitAdmin initializes an admin user from environment variables.
// It requires non-empty email, password, and totpSecret.
//
// The password and TOTP secret are only applied when the admin account is
// created. On later starts an existing account keeps the credentials it has,
// so a password rotated in the UI is not silently reverted. Use
// InitAdminWithReset (ADMIN_FORCE_RESET=true) to deliberately overwrite them.
func InitAdmin(ctx context.Context, email, password, totpSecret string) error {
	return InitAdminWithReset(ctx, email, password, totpSecret, false)
}

// InitAdminWithReset is InitAdmin with an explicit opt-in to overwrite the
// password hash and TOTP secret of an existing admin account.
func InitAdminWithReset(ctx context.Context, email, password, totpSecret string, forceReset bool) error {
	email = NormalizeEmail(email)
	if email == "" || password == "" {
		return nil // No admin config provided, skip seeding
	}

	if totpSecret == "" {
		return errors.New("ADMIN_TOTP_SECRET is required for admin initialization")
	}

	hashedPassword, err := HashPassword(password)
	if err != nil {
		return err
	}

	rssToken, err := GenerateToken()
	if err != nil {
		return err
	}
	totpSecret = security.SealSecret(totpSecret)

	if forceReset {
		slog.Warn("ADMIN_FORCE_RESET is set: overwriting admin password and TOTP secret from environment")
		_, err = db.Pool.Exec(ctx, `
			INSERT INTO users (email, password_hash, is_email_verified, is_admin, totp_secret, is_totp_enabled, rss_feed_token, rss_feed_token_hash)
			VALUES ($1, $2, TRUE, TRUE, $3, TRUE, $4, $5)
			ON CONFLICT (email) DO UPDATE SET
				password_hash = EXCLUDED.password_hash,
				is_admin = TRUE,
				totp_secret = EXCLUDED.totp_secret,
				is_totp_enabled = TRUE
		`, email, hashedPassword, totpSecret, security.SealSecret(rssToken), security.HashToken(rssToken))
		return err
	}

	// Seed only: keep the existing password and an already-enrolled TOTP
	// secret, but still guarantee the account is an admin with 2FA enforced.
	_, err = db.Pool.Exec(ctx, `
		INSERT INTO users (email, password_hash, is_email_verified, is_admin, totp_secret, is_totp_enabled, rss_feed_token, rss_feed_token_hash)
		VALUES ($1, $2, TRUE, TRUE, $3, TRUE, $4, $5)
		ON CONFLICT (email) DO UPDATE SET
			is_admin = TRUE,
			totp_secret = CASE
				WHEN users.is_totp_enabled AND COALESCE(users.totp_secret, '') <> '' THEN users.totp_secret
				ELSE EXCLUDED.totp_secret
			END,
			is_totp_enabled = TRUE
	`, email, hashedPassword, totpSecret, security.SealSecret(rssToken), security.HashToken(rssToken))

	return err
}

// TOTPVerifier checks a second-factor code against the user's TOTP secret.
// Implementations must reject codes whose time step was already consumed (for
// example by login), so one observed code cannot authorize a second action.
type TOTPVerifier func(secret string) (bool, error)

// ChangePassword re-authenticates the user with the current password and, when
// TOTP is enabled, with verifyTOTP. A nil verifier fails closed for TOTP users.
func ChangePassword(ctx context.Context, userID int, currentPassword, newPassword string, verifyTOTP TOTPVerifier) error {
	var hash string
	var isTOTPEnabled bool
	var secret string
	err := db.WebPool.QueryRow(ctx, "SELECT password_hash, is_totp_enabled, COALESCE(totp_secret, '') FROM users WHERE id = $1", userID).Scan(&hash, &isTOTPEnabled, &secret)
	if err != nil {
		return errors.New("user not found")
	}

	matched, errVer := verifyPasswordArgon2id(hash, currentPassword)
	if !matched || errVer != nil {
		return errors.New("invalid current password")
	}

	// Check the new password before consuming the TOTP step, so a rejected
	// password does not burn the user's current code.
	if len(newPassword) < MinPasswordLength {
		return errors.New("password must be at least 8 characters long")
	}

	if isTOTPEnabled {
		if verifyTOTP == nil {
			return errors.New("invalid TOTP code")
		}
		ok, err := verifyTOTP(security.OpenSecret(secret))
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("invalid TOTP code")
		}
	}

	newHash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}

	_, err = db.WebPool.Exec(ctx, "UPDATE users SET password_hash = $1 WHERE id = $2", newHash, userID)
	return err
}

func RequestEmailChange(ctx context.Context, userID int, newEmail string) (string, string, error) {
	oldToken, err := GenerateToken()
	if err != nil {
		return "", "", err
	}
	newToken, err := GenerateToken()
	if err != nil {
		return "", "", err
	}

	_, err = db.WebPool.Exec(ctx, `
		INSERT INTO email_change_requests (user_id, new_email, old_email_token, new_email_token)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (user_id) DO UPDATE SET
			new_email = EXCLUDED.new_email,
			old_email_token = EXCLUDED.old_email_token,
			new_email_token = EXCLUDED.new_email_token,
			old_email_confirmed = FALSE,
			new_email_confirmed = FALSE,
			created_at = CURRENT_TIMESTAMP
	`, userID, NormalizeEmail(newEmail), security.HashToken(oldToken), security.HashToken(newToken))

	return oldToken, newToken, err
}

// ConfirmEmailChange confirms a token from an email change flow.
// Returns (fullyConfirmed, newEmail, userID, error).
// The entire lookup, flag update, and final email change are done within a
// single transaction with a row lock (FOR UPDATE) to prevent races.
func ConfirmEmailChange(ctx context.Context, token string) (bool, string, int, error) {
	tx, err := db.WebPool.Begin(ctx)
	if err != nil {
		return false, "", 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tokenHash := security.HashToken(token)
	// Lock the row and fetch all fields in one query, with TTL check
	var userID int
	var newEmail string
	var oldConfirmed, newConfirmed bool
	var oldEmailToken, newEmailToken string

	err = tx.QueryRow(ctx, `
		SELECT user_id, new_email, old_email_confirmed, new_email_confirmed,
		       old_email_token, new_email_token
		FROM email_change_requests
		WHERE (old_email_token = $1 OR new_email_token = $1)
		  AND created_at > NOW() - INTERVAL '24 hours'
		FOR UPDATE
	`, tokenHash).Scan(&userID, &newEmail, &oldConfirmed, &newConfirmed, &oldEmailToken, &newEmailToken)

	if err != nil {
		return false, "", 0, fmt.Errorf("invalid or expired token: %w", err)
	}

	// Determine which token was used
	isOldToken := (oldEmailToken == tokenHash)

	if isOldToken {
		oldConfirmed = true
		_, err = tx.Exec(ctx, "UPDATE email_change_requests SET old_email_confirmed = TRUE WHERE user_id = $1", userID)
	} else {
		newConfirmed = true
		_, err = tx.Exec(ctx, "UPDATE email_change_requests SET new_email_confirmed = TRUE WHERE user_id = $1", userID)
	}

	if err != nil {
		return false, "", 0, err
	}

	if oldConfirmed && newConfirmed {
		// Both confirmed! Update user email and clean up request atomically
		_, err = tx.Exec(ctx, "UPDATE users SET email = $1, is_email_verified = TRUE WHERE id = $2", NormalizeEmail(newEmail), userID)
		if err != nil {
			return false, "", 0, err
		}
		_, err = tx.Exec(ctx, "DELETE FROM email_change_requests WHERE user_id = $1", userID)

		if err != nil {
			return false, "", 0, err
		}
	}

	if err = tx.Commit(ctx); err != nil {
		return false, "", 0, err
	}

	if oldConfirmed && newConfirmed {
		return true, newEmail, userID, nil
	}

	return false, "", userID, nil
}

// legacySecrets are the columns sealed at rest that older versions fill with plaintext.
// An older version (after a rollback) also leaves the hash for the lookup behind, so the
// hash is written together with the sealed value.
var legacySecrets = []struct {
	query, update string
	hashed        bool
}{
	{"SELECT id, totp_secret FROM users WHERE COALESCE(totp_secret, '') <> '' AND totp_secret NOT LIKE 'enc:v1:%'",
		"UPDATE users SET totp_secret = $1 WHERE id = $2 AND totp_secret = $3", false},
	{"SELECT id, rss_feed_token FROM users WHERE COALESCE(rss_feed_token, '') <> '' AND (rss_feed_token NOT LIKE 'enc:v1:%' OR rss_feed_token_hash IS NULL)",
		"UPDATE users SET rss_feed_token = $1, rss_feed_token_hash = $4 WHERE id = $2 AND rss_feed_token = $3", true},
	{"SELECT id, invite_code FROM teams WHERE invite_code NOT LIKE 'enc:v1:%' OR invite_code_hash IS NULL",
		"UPDATE teams SET invite_code = $1, invite_code_hash = $4 WHERE id = $2 AND invite_code = $3", true},
}

// EncryptLegacySecrets seals the values that older versions stored in plaintext and adds
// missing hashes. It runs at startup and is a no-op once every row is complete.
func EncryptLegacySecrets(ctx context.Context) error {
	for _, column := range legacySecrets {
		if err := encryptLegacyColumn(ctx, column.query, column.update, column.hashed); err != nil {
			return err
		}
	}
	return nil
}

func encryptLegacyColumn(ctx context.Context, query, update string, hashed bool) error {
	rows, err := db.Pool.Query(ctx, query)
	if err != nil {
		return err
	}
	legacy := map[int]string{}
	for rows.Next() {
		var id int
		var secret string
		if err := rows.Scan(&id, &secret); err != nil {
			rows.Close()
			return err
		}
		legacy[id] = secret
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for id, stored := range legacy {
		plain := security.OpenSecret(stored)
		if plain == "" {
			continue // sealed with another key
		}
		sealed := stored
		if !security.IsSealed(stored) {
			sealed = security.SealSecret(stored)
		}
		// Guarded on the old value so a concurrent change is not overwritten.
		args := []any{sealed, id, stored}
		if hashed {
			args = append(args, security.HashToken(plain))
		} else if sealed == stored {
			continue // no ENCRYPTION_KEY
		}
		if _, err := db.Pool.Exec(ctx, update, args...); err != nil {
			return err
		}
	}
	return nil
}
