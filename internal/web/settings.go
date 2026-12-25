package web

import (
	"context"
	"cve-tracker/internal/auth"
	"cve-tracker/internal/config"
	"cve-tracker/internal/security"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	"github.com/pquerna/otp/totp"
	"rsc.io/qr"
)

var errNoAsynqClient = errors.New("asynq client not configured")

func (a *App) SettingsHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	var email string
	var isTOTPEnabled bool
	err := a.Pool.QueryRow(r.Context(), "SELECT email, is_totp_enabled FROM users WHERE id = $1", userID).Scan(&email, &isTOTPEnabled)
	if err != nil {
		http.Error(w, "User not found", http.StatusInternalServerError)
		return
	}

	a.renderSettings(w, r, userID, map[string]interface{}{
		"Email":         email,
		"IsTOTPEnabled": isTOTPEnabled,
	})
}

// renderSettings renders the settings page and adds the user's RSS feed URL and
// webhook key, which every result and error render of the page shows.
func (a *App) renderSettings(w http.ResponseWriter, r *http.Request, userID int, data map[string]interface{}) {
	var feedToken string
	if err := a.Pool.QueryRow(r.Context(), "SELECT COALESCE(rss_feed_token, '') FROM users WHERE id = $1", userID).Scan(&feedToken); err != nil {
		log.Printf("Error loading feed token: %v", err)
	}
	if feedToken = security.OpenSecret(feedToken); feedToken != "" {
		data["FeedURL"] = strings.TrimRight(config.AppConfig.BaseURL, "/") + "/feed?token=" + url.QueryEscape(feedToken)
	}
	data["WebhookKey"] = security.WebhookKey(config.AppConfig.WebhookSecret, userID)
	a.RenderTemplate(w, r, "settings.html", data)
}

// RegenerateFeedTokenHandler issues a new RSS feed token, which also revokes the old feed URL.
func (a *App) RegenerateFeedTokenHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	token, err := auth.GenerateToken()
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if _, err := a.Pool.Exec(r.Context(), "UPDATE users SET rss_feed_token = $1, rss_feed_token_hash = $2 WHERE id = $3", security.SealSecret(token), security.HashToken(token), userID); err != nil {
		log.Printf("Error regenerating feed token: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	a.LogActivity(r.Context(), userID, "settings", "Regenerated RSS feed URL", a.GetClientIP(r), r.UserAgent())
	http.Redirect(w, r, "/settings", http.StatusFound)
}

func (a *App) GenerateTOTPHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	var email string
	if err := a.Pool.QueryRow(r.Context(), "SELECT email FROM users WHERE id = $1", userID).Scan(&email); err != nil {
		http.Error(w, "User not found", http.StatusInternalServerError)
		return
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "CVETacker",
		AccountName: email,
	})
	if err != nil {
		http.Error(w, "Error generating TOTP", http.StatusInternalServerError)
		return
	}

	// Save secret to db. Only allowed while 2FA is not yet active: re-enrolling
	// an enabled account would let anyone holding a session swap the victim's
	// authenticator without knowing the current code.
	res, err := a.Pool.Exec(r.Context(), "UPDATE users SET totp_secret = $1 WHERE id = $2 AND is_totp_enabled = FALSE", security.SealSecret(key.Secret()), userID)
	if err != nil {
		http.Error(w, "Error saving TOTP secret", http.StatusInternalServerError)
		return
	}
	if res.RowsAffected() == 0 {
		http.Redirect(w, r, "/settings?error=2FA+is+already+enabled", http.StatusFound)
		return
	}

	session, _ := a.SessionStore.Get(r, "vulfixx-session")
	session.Values["totp_setup_ts"] = a.Now().Unix()
	session.Values["totp_setup_attempts"] = 0
	_ = session.Save(r, w)

	// Generate QR
	code, err := qr.Encode(key.URL(), qr.M)
	if err != nil {
		http.Error(w, "Error generating QR", http.StatusInternalServerError)
		return
	}

	qrBase64 := base64.StdEncoding.EncodeToString(code.PNG())

	a.renderSettings(w, r, userID, map[string]interface{}{
		"Email":         email,
		"IsTOTPEnabled": false,
		"QRBase64":      qrBase64,
		"Secret":        key.Secret(),
	})
}

func (a *App) VerifyTOTPHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/settings", http.StatusFound)
		return
	}
	code := r.FormValue("totp_code")

	var secret string
	err := a.Pool.QueryRow(r.Context(), "SELECT totp_secret FROM users WHERE id = $1", userID).Scan(&secret)
	secret = security.OpenSecret(secret)
	if err != nil || secret == "" {
		http.Redirect(w, r, "/settings", http.StatusFound)
		return
	}

	session, _ := a.SessionStore.Get(r, "vulfixx-session")
	setupTS, _ := getSessionInt64(session.Values["totp_setup_ts"])
	attempts, _ := getSessionInt(session.Values["totp_setup_attempts"])

	if setupTS == 0 || a.Now().Unix()-setupTS > 600 {
		delete(session.Values, "totp_setup_ts")
		delete(session.Values, "totp_setup_attempts")
		_ = session.Save(r, w)
		_, _ = a.Pool.Exec(r.Context(), "UPDATE users SET totp_secret = NULL WHERE id = $1 AND is_totp_enabled = FALSE", userID)
		http.Redirect(w, r, "/settings?error=Setup+expired+or+invalid", http.StatusFound)
		return
	}

	if attempts >= 5 {
		delete(session.Values, "totp_setup_ts")
		delete(session.Values, "totp_setup_attempts")
		_ = session.Save(r, w)
		_, _ = a.Pool.Exec(r.Context(), "UPDATE users SET totp_secret = NULL WHERE id = $1 AND is_totp_enabled = FALSE", userID)
		http.Redirect(w, r, "/settings?error=Too+many+attempts", http.StatusFound)
		return
	}

	// consumeTOTP records the time step, so the setup code cannot be replayed at login.
	valid, err := a.consumeTOTP(r.Context(), userID, code, secret)
	if err != nil {
		log.Printf("Error validating TOTP code: %v", err)
		http.Redirect(w, r, "/settings?error=Invalid+TOTP+code", http.StatusFound)
		return
	}
	if valid {
		if _, err := a.Pool.Exec(r.Context(), "UPDATE users SET is_totp_enabled = TRUE WHERE id = $1", userID); err != nil {
			log.Printf("Error enabling TOTP: %v", err)
			_ = session.Save(r, w)
			http.Redirect(w, r, "/settings?error=Failed+to+enable+2FA", http.StatusFound)
			return
		}
		delete(session.Values, "totp_setup_ts")
		delete(session.Values, "totp_setup_attempts")
		session.Values["totp_verified"] = true
		_ = session.Save(r, w)
		a.LogActivity(r.Context(), userID, "totp_enabled", "Successfully enabled 2FA", a.GetClientIP(r), r.UserAgent())
	} else {
		session.Values["totp_setup_attempts"] = attempts + 1
		_ = session.Save(r, w)
		http.Redirect(w, r, "/settings?error=Invalid+TOTP+code", http.StatusFound)
		return
	}

	http.Redirect(w, r, "/settings", http.StatusFound)
}

// ChangePasswordHandler handles changing user passwords.
// @Summary Change User Password
// @Description Update the password of the authenticated user.
// @Tags Settings
// @Accept x-www-form-urlencoded
// @Produce html
// @Param current_password formData string true "Current Password"
// @Param new_password formData string true "New Password"
// @Param confirm_password formData string true "Confirm New Password"
// @Param totp_code formData string false "TOTP Code"
// @Success 200 {string} string "Success"
// @Failure 400 {string} string "Bad Request"
// @Router /settings/password [post]
func (a *App) ChangePasswordHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/settings", http.StatusFound)
		return
	}

	currentPassword := r.FormValue("current_password")
	newPassword := r.FormValue("new_password")
	confirmPassword := r.FormValue("confirm_password")
	totpCode := r.FormValue("totp_code")

	var email string
	var isTOTPEnabled bool
	err := a.Pool.QueryRow(r.Context(), "SELECT email, is_totp_enabled FROM users WHERE id = $1", userID).Scan(&email, &isTOTPEnabled)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	renderError := func(msg string) {
		a.renderSettings(w, r, userID, map[string]interface{}{
			"Email":         email,
			"IsTOTPEnabled": isTOTPEnabled,
			"PasswordError": msg,
		})
	}

	if newPassword != confirmPassword {
		renderError("New passwords do not match")
		return
	}

	reqVal := ChangePasswordRequest{
		CurrentPassword: currentPassword,
		NewPassword:     newPassword,
		ConfirmPassword: confirmPassword,
		TOTPCode:        totpCode,
	}
	if err := Validate.Struct(reqVal); err != nil {
		renderError("New password must be at least 8 characters.")
		return
	}

	// Use the same monotonic consumer as login so a TOTP code already accepted
	// for login (or any earlier step) cannot be replayed to change the password.
	verifyTOTP := func(secret string) (bool, error) {
		return a.consumeTOTP(r.Context(), userID, totpCode, secret)
	}
	// Without this budget a stolen session could guess the password and then the
	// TOTP code here at the global request rate, far above the login limits.
	// Its own counter: the password-only forms clear theirs on success, which would
	// otherwise reset the TOTP guesses counted here.
	failKey := "pwchange_failures:" + strconv.Itoa(userID)
	if limited, _ := a.reserveAttempts(r.Context(), loginFailureWindow, []string{failKey}, []int{reauthMaxFailures}); limited {
		renderError("Too many attempts. Please try again later.")
		return
	}
	err = auth.ChangePassword(r.Context(), userID, currentPassword, newPassword, verifyTOTP)
	if err == nil {
		a.clearFailures(r.Context(), failKey)
	}
	if err != nil {
		errMsg := err.Error()
		// Map known errors to safe user-facing messages; log unknown ones
		switch {
		case strings.Contains(errMsg, "current password"):
			renderError("Current password is incorrect")
		case strings.Contains(errMsg, "too short") || strings.Contains(errMsg, "at least"):
			renderError("New password is too short (minimum 8 characters)")
		case strings.Contains(errMsg, "TOTP") || strings.Contains(errMsg, "totp"):
			renderError("Invalid or missing 2FA code")
		default:
			// #nosec G706 -- the %q format specifier automatically escapes control characters, making log injection impossible
			log.Printf("ChangePassword unexpected error for user %d: %q", userID, err.Error())
			renderError("Unable to change password. Please try again later.")
		}
		return
	}

	// Revoke all other sessions so a hijacked session does not survive the
	// password change; the session making the change stays signed in.
	currentSessionID := ""
	if session, err := a.SessionStore.Get(r, "vulfixx-session"); err == nil {
		currentSessionID = session.ID
	}
	a.RevokeUserSessions(r.Context(), userID, currentSessionID)

	a.LogActivity(r.Context(), userID, "password_changed", "Successfully updated account password", a.GetClientIP(r), r.UserAgent())

	a.renderSettings(w, r, userID, map[string]interface{}{
		"Email":           email,
		"IsTOTPEnabled":   isTOTPEnabled,
		"PasswordSuccess": "Password updated successfully.",
	})
}

// ChangeEmailHandler handles user request to change email.
// @Summary Change User Email
// @Description Initiate a request to change the authenticated user's email address.
// @Tags Settings
// @Accept x-www-form-urlencoded
// @Produce html
// @Param new_email formData string true "New Email Address"
// @Param password formData string true "Current Password"
// @Success 200 {string} string "Success"
// @Failure 400 {string} string "Bad Request"
// @Router /settings/email [post]
func (a *App) ChangeEmailHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/settings", http.StatusFound)
		return
	}

	newEmail := auth.NormalizeEmail(r.FormValue("new_email"))
	password := r.FormValue("password")

	var email string
	var isTOTPEnabled bool
	if err := a.Pool.QueryRow(r.Context(), "SELECT email, is_totp_enabled FROM users WHERE id = $1", userID).Scan(&email, &isTOTPEnabled); err != nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	renderError := func(msg string) {
		a.renderSettings(w, r, userID, map[string]interface{}{
			"Email":         email,
			"IsTOTPEnabled": isTOTPEnabled,
			"EmailError":    msg,
		})
	}

	reqVal := ChangeEmailRequest{
		NewEmail: newEmail,
		Password: password,
	}
	if err := Validate.Struct(reqVal); err != nil {
		renderError("Invalid email format or empty password field.")
		return
	}

	if !a.verifyAccountPassword(r.Context(), userID, email, password) {
		renderError("Invalid password")
		return
	}
	// Each request mails an arbitrary address: cap it so the form cannot be
	// looped to flood a third party from this instance's SMTP identity.
	if limited, _ := a.reserveAttempts(r.Context(), time.Hour, []string{"email_change:" + strconv.Itoa(userID)}, []int{emailChangeMaxPerHour}); limited {
		renderError("Too many email change requests. Please try again later.")
		return
	}

	oldToken, newToken, err := auth.RequestEmailChange(r.Context(), userID, newEmail)
	if err != nil {
		renderError("Error requesting email change")
		return
	}

	// Enqueue both email change notifications as a single task
	combinedPayload, _ := json.Marshal(map[string]string{
		"old_email": email,
		"old_token": oldToken,
		"new_email": newEmail,
		"new_token": newToken,
	})

	var enqueueErr error
	if a.AsynqClient != nil {
		task := asynq.NewTask("task:email_change", combinedPayload)
		_, enqueueErr = a.AsynqClient.EnqueueContext(r.Context(), task)
	} else {
		enqueueErr = errNoAsynqClient
	}

	if enqueueErr != nil {
		log.Printf("Error enqueueing email change payloads: %v", enqueueErr)
		renderError("Error requesting email change")
		return
	}

	a.LogActivity(r.Context(), userID, "email_change_requested", "Email change requested", a.GetClientIP(r), r.UserAgent())

	a.renderSettings(w, r, userID, map[string]interface{}{
		"Email":         email,
		"IsTOTPEnabled": isTOTPEnabled,
		"EmailSuccess":  "Email change requested. Please confirm on BOTH your old and new email addresses.",
	})
}

func (a *App) DeleteAccountHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if r.Method != "POST" {
		http.Redirect(w, r, "/settings", http.StatusFound)
		return
	}

	password := r.FormValue("password")

	var email string
	if err := a.Pool.QueryRow(r.Context(), "SELECT email FROM users WHERE id = $1", userID).Scan(&email); err != nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	if !a.verifyAccountPassword(r.Context(), userID, email, password) {
		a.renderSettings(w, r, userID, map[string]interface{}{
			"Email":       email,
			"DeleteError": "Invalid password",
		})
		return
	}

	if _, err := a.deleteUser(r.Context(), userID, false); err != nil {
		log.Printf("Error deleting account %d: %v", userID, err) // #nosec G706 -- userID is an integer
		http.Error(w, "Error deleting account", http.StatusInternalServerError)
		return
	}
	// The user's own activity rows are gone with the account; keep one audit line.
	slog.Info("Account deleted by its owner", "user_id", userID, "ip", a.GetClientIP(r))

	// Clear this and every other session of the deleted account
	a.RevokeUserSessions(r.Context(), userID, "")
	session, _ := a.SessionStore.Get(r, "vulfixx-session")
	session.Options.MaxAge = -1
	if err := session.Save(r, w); err != nil {
		log.Printf("Error saving session: %v", err)
	}

	http.Redirect(w, r, "/register", http.StatusFound)
}

// verifyAccountPassword re-authenticates a signed-in user for a sensitive
// settings action. Failures are counted per user ID, not per email like login:
// the forms still cannot be used to brute-force the password, and someone
// hammering the login form with a victim's address cannot lock the victim out
// of changing their email or deleting their account.
func (a *App) verifyAccountPassword(ctx context.Context, userID int, email, password string) bool {
	key := settingsFailureKey(userID)
	if limited, _ := a.reserveAttempts(ctx, loginFailureWindow, []string{key}, []int{reauthMaxFailures}); limited {
		return false
	}
	if _, err := auth.Login(ctx, email, password); err != nil {
		return false
	}
	a.clearFailures(ctx, key)
	return true
}

// deleteUser removes an account and deletes, with their data, the teams it
// leaves without any member: such a team would otherwise stay joinable through
// its old invite code. A team that keeps members but loses its last owner gets its
// longest-standing member as owner, because only an owner can invite or remove people.
// With keepAdmins, admin accounts are not deleted. It
// reports whether a user row was removed.
func (a *App) deleteUser(ctx context.Context, userID int, keepAdmins bool) (bool, error) {
	tx, err := a.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Collected before the delete: the cascade removes the membership rows.
	var teamIDs []int32
	if err := tx.QueryRow(ctx, "SELECT COALESCE(array_agg(team_id), '{}') FROM team_members WHERE user_id = $1", userID).Scan(&teamIDs); err != nil {
		return false, err
	}
	// Lock the team rows first, like every other change of memberships. A join holds a
	// share lock on its team until it commits, so this waits for it and the statements
	// below see the new member instead of deleting a team someone just joined.
	if _, err := tx.Exec(ctx, "SELECT 1 FROM teams WHERE id = ANY($1) ORDER BY id FOR UPDATE", teamIDs); err != nil {
		return false, err
	}
	// Team rows the user wrote belong to the team: keep them by clearing their
	// author, so the user delete below only cascades to personal rows.
	if _, err := tx.Exec(ctx, `
		WITH deletable AS (SELECT 1 FROM users WHERE id = $1 AND (is_admin = FALSE OR NOT $2)),
		a AS (UPDATE assets SET user_id = NULL WHERE user_id = $1 AND team_id IS NOT NULL AND EXISTS (SELECT 1 FROM deletable)),
		s AS (UPDATE user_cve_status SET user_id = NULL WHERE user_id = $1 AND team_id IS NOT NULL AND EXISTS (SELECT 1 FROM deletable))
		UPDATE cve_notes SET user_id = NULL WHERE user_id = $1 AND team_id IS NOT NULL AND EXISTS (SELECT 1 FROM deletable)`, userID, keepAdmins); err != nil {
		return false, err
	}
	res, err := tx.Exec(ctx, "DELETE FROM users WHERE id = $1 AND (is_admin = FALSE OR NOT $2)", userID, keepAdmins)
	if err != nil {
		return false, err
	}
	if res.RowsAffected() == 0 {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM teams t WHERE t.id = ANY($1)
		AND NOT EXISTS (SELECT 1 FROM team_members m WHERE m.team_id = t.id)`, teamIDs); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE team_members m SET role = 'owner' WHERE m.team_id = ANY($1)
		AND NOT EXISTS (SELECT 1 FROM team_members o WHERE o.team_id = m.team_id AND o.role = 'owner')
		AND m.user_id = (SELECT f.user_id FROM team_members f WHERE f.team_id = m.team_id ORDER BY f.joined_at, f.user_id LIMIT 1)`, teamIDs); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}
