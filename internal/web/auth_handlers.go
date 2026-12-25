package web

import (
	"crypto/rand"
	"crypto/sha256"
	"cve-tracker/internal/auth"
	"cve-tracker/internal/security"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/hibiken/asynq"
)

// LoginHandler handles user authentication.
// @Summary User Login
// @Description Authenticate a user with email, password and optional TOTP code.
// @Tags Auth
// @Accept x-www-form-urlencoded
// @Produce html
// @Param email formData string true "User Email"
// @Param password formData string true "User Password"
// @Param totp_code formData string false "TOTP 2FA Code"
// @Success 200 {string} string "Success"
// @Failure 400 {string} string "Bad Request"
// @Failure 401 {string} string "Unauthorized"
// @Router /login [post]
func (a *App) LoginHandler(w http.ResponseWriter, r *http.Request) {
	clientIP := a.GetClientIP(r)
	if r.Method == http.MethodGet {
		rlKeyGet := loginIPFailureKey(clientIP)
		if count, err := a.Redis.Get(r.Context(), rlKeyGet).Int(); err == nil && count >= loginIPMaxFailures {
			a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Error": "Too many attempts"})
			return
		}
		a.RenderTemplate(w, r, "login.html", nil)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}
	email := r.FormValue("email")
	password := r.FormValue("password")
	totpCode := r.FormValue("totp_code")

	session, err := a.SessionStore.Get(r, "vulfixx-session")
	if err != nil {
		log.Printf("Error getting session: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Check if this is a TOTP submission for a pre-authenticated user
	preAuthUserID, hasPreAuth := getSessionInt(session.Values["pre_auth_user_id"])

	if hasPreAuth && totpCode != "" {
		if err := Validate.Var(totpCode, "required,numeric,len=6"); err != nil {
			a.RenderTemplate(w, r, "login.html", map[string]interface{}{
				"Error":       "Invalid TOTP code format.",
				"RequireTOTP": true,
			})
			return
		}
	} else {
		// Validate login inputs
		reqVal := LoginRequest{
			Email:    email,
			Password: password,
			TOTPCode: totpCode,
		}
		if err := Validate.Struct(reqVal); err != nil {
			a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Error": "Invalid email format or empty fields."})
			return
		}
	}

	if hasPreAuth && totpCode != "" {
		preAuthTS, _ := getSessionInt64(session.Values["pre_auth_ts"])

		if time.Now().Unix()-preAuthTS > 300 {
			delete(session.Values, "pre_auth_user_id")
			delete(session.Values, "pre_auth_ts")
			delete(session.Values, "pre_auth_attempts")
			if err := session.Save(r, w); err != nil {
				log.Printf("Error saving session: %v", err)
			}
			a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Error": "Session expired"})
			return
		}

		// Count this guess against the per-network and per-account budgets before
		// checking TOTP. Fail closed if the counters cannot be updated.
		rlKey := loginIPFailureKey(clientIP)
		acctKey := totpAccountFailureKey(preAuthUserID)
		if limited, err := a.reserveAttempts(r.Context(), loginFailureWindow, []string{rlKey, acctKey}, []int{loginIPMaxFailures, totpAccountMaxFailures}); limited {
			msg := "Too many attempts"
			if err != nil {
				msg = "Login is temporarily unavailable. Please try again later."
			}
			a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Error": msg})
			return
		}

		var isTOTPEnabled bool
		var secret string
		err := a.Pool.QueryRow(r.Context(), "SELECT is_totp_enabled, COALESCE(totp_secret, '') FROM users WHERE id = $1", preAuthUserID).Scan(&isTOTPEnabled, &secret)
		secret = security.OpenSecret(secret)
		if err != nil {
			log.Printf("DB error fetching TOTP secret: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}

		if !isTOTPEnabled || secret == "" {
			// #nosec G706 -- preAuthUserID is an integer
			log.Printf("User %d in pre-auth but TOTP not enabled or secret missing", preAuthUserID)
			delete(session.Values, "pre_auth_user_id")
			delete(session.Values, "pre_auth_ts")
			delete(session.Values, "pre_auth_attempts")
			if err := session.Save(r, w); err != nil {
				log.Printf("Error saving session: %v", err)
			}
			a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Error": "2FA is not properly configured"})
			return
		}

		// consumeTOTP also rejects replays of an already-used (or older) code.
		valid, err := a.consumeTOTP(r.Context(), preAuthUserID, totpCode, secret)
		if err != nil {
			a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Error": "Login is temporarily unavailable. Please try again later."})
			return
		}
		if !valid {
			// Bound guesses per pre-auth session: after preAuthMaxAttempts the
			// password has to be entered again.
			attempts, _ := getSessionInt(session.Values["pre_auth_attempts"])
			attempts++
			if attempts >= preAuthMaxAttempts {
				delete(session.Values, "pre_auth_user_id")
				delete(session.Values, "pre_auth_ts")
				delete(session.Values, "pre_auth_attempts")
				if err := session.Save(r, w); err != nil {
					log.Printf("Error saving session: %v", err)
				}
				a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Error": "Too many invalid codes. Please sign in again."})
				return
			}
			session.Values["pre_auth_attempts"] = attempts
			if err := session.Save(r, w); err != nil {
				log.Printf("Error saving session: %v", err)
			}
			a.RenderTemplate(w, r, "login.html", map[string]interface{}{
				"Error":       "Invalid TOTP code",
				"RequireTOTP": true,
			})
			return
		}
		// Clear the account counter on success. The per-network counter only gets
		// this attempt back, so a successful login cannot reset a shared budget.
		a.clearFailures(r.Context(), acctKey)
		a.refundAttempts(r.Context(), rlKey)

		// Regenerate session to prevent session fixation. preAuthUserID was read from
		// the old session earlier; regenerateSession clears Values, which is what we
		// want here since the pre-auth marker must not survive.
		if err := regenerateSession(r, w, session); err != nil {
			log.Printf("Error invalidating pre-auth session: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		session.Values["user_id"] = preAuthUserID
		session.Values["login_at"] = a.Now().Unix()
		session.Values["totp_verified"] = true

		var isAdmin bool
		err = a.Pool.QueryRow(r.Context(), "SELECT is_admin FROM users WHERE id = $1", preAuthUserID).Scan(&isAdmin)
		if err != nil {
			log.Printf("DB error fetching is_admin: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		session.Values["is_admin"] = isAdmin

		if err := session.Save(r, w); err != nil {
			log.Printf("Error saving new session: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		a.EnforceConcurrentSessions(r.Context(), preAuthUserID, session.ID)
		a.LogActivity(r.Context(), preAuthUserID, "login", "Successful 2FA login", a.GetClientIP(r), r.UserAgent())
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}

	rlKeyLogin := loginIPFailureKey(clientIP)
	acctKeyLogin := loginAccountFailureKey(email)
	keys, limits := []string{rlKeyLogin, acctKeyLogin}, []int{loginIPMaxFailures, loginAccountMaxFailures}
	if a.isLoginDevice(r, email) {
		keys, limits = keys[:1], limits[:1]
	}
	if limited, err := a.reserveAttempts(r.Context(), loginFailureWindow, keys, limits); limited {
		msg := "Too many attempts"
		if err != nil {
			msg = "Login is temporarily unavailable. Please try again later."
		}
		a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Error": msg})
		return
	}

	user, err := auth.Login(r.Context(), email, password)
	if err != nil {
		a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Error": "Invalid credentials"})
		return
	}
	a.clearFailures(r.Context(), acctKeyLogin)
	a.refundAttempts(r.Context(), rlKeyLogin)

	// Block login for users who have not verified their email. Instead of
	// establishing a session, re-render the login page with a banner that offers
	// an inline, rate-limited "resend verification email" action.
	if !user.IsEmailVerified {
		a.LogActivity(r.Context(), user.ID, "login_blocked", "Login blocked: email not verified", clientIP, r.UserAgent())
		a.RenderTemplate(w, r, "login.html", map[string]interface{}{
			"Unverified":      true,
			"UnverifiedEmail": email,
		})
		return
	}

	// Only verified owners get a login device: an unverified account can still be
	// taken over by re-registering, which must not inherit a device.
	a.rememberLoginDevice(w, r, user.ID)

	if user.IsTOTPEnabled {
		// Start from an empty session: the old one may be signed in as someone else,
		// or have been revoked while the password was being checked.
		if err := regenerateSession(r, w, session); err != nil {
			log.Printf("Error invalidating old session: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		session.Values["pre_auth_user_id"] = user.ID
		session.Values["pre_auth_ts"] = time.Now().Unix()
		session.Values["pre_auth_attempts"] = 0
		if err := session.Save(r, w); err != nil {
			log.Printf("Error saving session: %v", err)
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		a.LogActivity(r.Context(), user.ID, "login_attempt", "Password correct, awaiting 2FA", clientIP, r.UserAgent())

		a.RenderTemplate(w, r, "login.html", map[string]interface{}{
			"RequireTOTP": true,
		})
		return
	}

	// Regenerate session to prevent session fixation
	if err := regenerateSession(r, w, session); err != nil {
		log.Printf("Error invalidating old session: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	session.Values["user_id"] = user.ID
	session.Values["login_at"] = a.Now().Unix()
	session.Values["is_admin"] = user.IsAdmin
	if err := session.Save(r, w); err != nil {
		log.Printf("Error saving new session: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	a.EnforceConcurrentSessions(r.Context(), user.ID, session.ID)
	a.LogActivity(r.Context(), user.ID, "login", "Successful login", clientIP, r.UserAgent())

	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

// RegisterHandler handles user registration.
// @Summary User Registration
// @Description Register a new user with email, password, password confirmation, and captcha answer.
// @Tags Auth
// @Accept x-www-form-urlencoded
// @Produce html
// @Param email formData string true "User Email"
// @Param password formData string true "User Password"
// @Param password_confirm formData string true "Confirm Password"
// @Param captcha formData string true "Captcha Answer"
// @Success 200 {string} string "Success"
// @Failure 400 {string} string "Bad Request"
// @Router /register [post]
func (a *App) RegisterHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		a.RenderTemplate(w, r, "register.html", nil)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// IP-based rate limit for registration. Every POST counts, including failed
	// captcha or validation attempts, so guessing the captcha is not free.
	clientIP := a.GetClientIP(r)
	rlKey := "reg_limit:" + rateLimitSubject(clientIP)
	if limited, err := a.reserveAttempts(r.Context(), time.Hour, []string{rlKey}, []int{regMaxAttempts}); limited {
		msg := "Too many registration attempts. Please try again in an hour."
		if err != nil {
			msg = "Registration is temporarily unavailable. Please try again later."
		}
		a.RenderTemplate(w, r, "register.html", map[string]interface{}{"Error": msg})
		return
	}

	if err := r.ParseForm(); err != nil {
		a.RenderTemplate(w, r, "register.html", map[string]interface{}{"Error": "Invalid form"})
		return
	}
	email := auth.NormalizeEmail(r.FormValue("email"))
	password := r.FormValue("password")
	passwordConfirm := r.FormValue("password_confirm")
	captchaAnswer := r.FormValue("captcha")

	// Validate inputs using go-playground/validator
	reqVal := RegisterRequest{
		Email:           email,
		Password:        password,
		PasswordConfirm: passwordConfirm,
		Captcha:         captchaAnswer,
	}
	if err := Validate.Struct(reqVal); err != nil {
		a.RenderTemplate(w, r, "register.html", map[string]interface{}{"Error": "Password must be at least 8 characters and passwords must match."})
		return
	}

	if !a.consumeCaptcha(w, r, captchaAnswer) {
		a.RenderTemplate(w, r, "register.html", map[string]interface{}{"Error": "Invalid captcha answer"})
		return
	}

	// The count does not depend on whether an account exists, so the message reveals nothing.
	if limited, err := a.reserveVerificationMail(r, email); limited {
		msg := "Too many registration attempts for this address. Please try again in 30 minutes."
		if err != nil {
			msg = "Registration is temporarily unavailable. Please try again later."
		}
		a.RenderTemplate(w, r, "register.html", map[string]interface{}{"Error": msg})
		return
	}

	const registeredMsg = "Registration successful. Please check your email to verify your account."
	token, err := auth.Register(r.Context(), email, password)
	if err != nil {
		if errors.Is(err, auth.ErrConflict) {
			// Same response as a new account, so the form cannot enumerate emails.
			a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": registeredMsg})
			return
		}
		http.Error(w, "Registration failed", http.StatusInternalServerError)
		return
	}

	// Push email verification payload to redis queue
	payload, err := json.Marshal(map[string]string{
		"email": email,
		"token": token,
	})
	if err != nil {
		log.Printf("Error marshaling verification payload: %v", err)
		// Rollback: delete the user we just created since we can't send verification
		if _, delErr := a.Pool.Exec(r.Context(), "DELETE FROM users WHERE email = $1", email); delErr != nil {
			// #nosec G706 -- sanitized via sanitizeForLog and redactEmail
			log.Printf("Error rolling back user creation for %q: %v", sanitizeForLog(security.MaskEmail(email)), delErr)
		}
		a.RenderTemplate(w, r, "register.html", map[string]interface{}{"Error": "Registration failed"})
		return
	}

	var enqueueErr error
	if a.AsynqClient != nil {
		task := asynq.NewTask("task:email_verification", payload)
		_, enqueueErr = a.AsynqClient.EnqueueContext(r.Context(), task)
	} else {
		enqueueErr = errNoAsynqClient
	}

	if enqueueErr != nil {
		log.Printf("Error enqueueing verification payload: %v", enqueueErr)
		// Rollback: delete the user we just created since we can't send verification
		if _, delErr := a.Pool.Exec(r.Context(), "DELETE FROM users WHERE email = $1", email); delErr != nil {
			// #nosec G706 -- sanitized via sanitizeForLog and redactEmail
			log.Printf("Error rolling back user creation for %q: %v", sanitizeForLog(security.MaskEmail(email)), delErr)
		}
		a.RenderTemplate(w, r, "register.html", map[string]interface{}{"Error": "Registration failed"})
		return
	}
	// #nosec G706 -- sanitized via sanitizeForLog and redactEmail
	log.Printf("Verification queued for %q", sanitizeForLog(security.MaskEmail(email)))

	a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": registeredMsg})
}

func (a *App) ResendVerificationHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		a.RenderTemplate(w, r, "resend_verification.html", nil)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// IP-based rate limit: 5 attempts per hour, every attempt counts.
	if limited, _ := a.reserveAttempts(r.Context(), time.Hour, []string{resendIPKey(a.GetClientIP(r))}, []int{resendIPMaxAttempts}); limited {
		log.Printf("IP rate limit hit for resend: %s", "REDACTED_IP")
		a.RenderTemplate(w, r, "resend_verification.html", map[string]interface{}{"Error": "Too many resend attempts. Please try again in an hour."})
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form", http.StatusBadRequest)
		return
	}

	email := auth.NormalizeEmail(r.FormValue("email"))

	if !a.consumeCaptcha(w, r, r.FormValue("captcha")) {
		a.RenderTemplate(w, r, "resend_verification.html", map[string]interface{}{"Error": "Invalid captcha answer", "Email": email})
		return
	}

	if limited, _ := a.reserveVerificationMail(r, email); limited {
		log.Printf("Email rate limit hit for resend: %s", security.MaskEmail(email)) // #nosec G706
		a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": "If this email is registered and unverified, a new verification link will be sent."})
		return
	}

	// The as-typed address lets an exact-case account win over a case duplicate.
	userID, token, oldToken, oldLastResend, err := auth.ResendVerificationToken(r.Context(), r.FormValue("email"))
	if err != nil {
		// Log the real error internally but show generic success message to prevent enumeration
		log.Printf("Error resending verification for %q: %v", security.MaskEmail(email), err) /* #nosec G706 */
		a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": "If this email is registered and unverified, a new verification link will be sent."})
		return
	}

	// Push to queue
	payload, err := json.Marshal(map[string]string{
		"email": email,
		"token": token,
	})
	if err != nil {
		log.Printf("Error marshaling verification payload: %v", err)
		a.rollbackResend(r, userID, oldToken, oldLastResend)
		a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": "If this email is registered and unverified, a new verification link will be sent."})
		return
	}

	var enqueueErr error
	if a.AsynqClient != nil {
		task := asynq.NewTask("task:email_verification", payload)
		_, enqueueErr = a.AsynqClient.EnqueueContext(r.Context(), task)
	} else {
		enqueueErr = errNoAsynqClient
	}

	if enqueueErr != nil {
		log.Printf("Error enqueueing verification payload: %v", enqueueErr)
		a.rollbackResend(r, userID, oldToken, oldLastResend)
		a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": "If this email is registered and unverified, a new verification link will be sent."})
		return
	}

	a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": "If this email is registered and unverified, a new verification link will be sent."})
}

const (
	resendIPMaxAttempts = 5
	// Verification mails to one address per 30 minutes: from one network, and in total. The
	// total is higher, so that one network cannot use up the budget of someone else's address.
	mailNetworkMaxAttempts = 3
	mailAddressMaxAttempts = 10
)

// reserveVerificationMail counts a mail that a registration or a resend form sends to email.
func (a *App) reserveVerificationMail(r *http.Request, email string) (bool, error) {
	key := verificationMailKey(email)
	networkKey := key + ":" + rateLimitSubject(a.GetClientIP(r))
	return a.reserveAttempts(r.Context(), 30*time.Minute, []string{networkKey, key}, []int{mailNetworkMaxAttempts, mailAddressMaxAttempts})
}

func resendIPKey(clientIP string) string {
	return "resend_limit:" + rateLimitSubject(clientIP)
}

func verificationMailKey(email string) string {
	// user+tag@ usually reaches the same mailbox as user@.
	local, domain, _ := strings.Cut(auth.NormalizeEmail(email), "@")
	local, _, _ = strings.Cut(local, "+")
	sum := sha256.Sum256([]byte(local + "@" + domain))
	return "resend_email_limit:" + hex.EncodeToString(sum[:])
}

// captchaTTL is how long a captcha can be answered; its used-marker lives as long.
const captchaTTL = 10 * time.Minute

// newCaptchaID returns "<unix issue time>.<random>" so the issue time travels with the id.
func newCaptchaID() (string, error) {
	tok, err := auth.GenerateToken()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d.%s", time.Now().Unix(), tok), nil
}

// consumeCaptcha checks the submitted answer against the session and always
// clears it, so each captcha image is good for exactly one attempt. The session
// may be a client-side cookie that can be replayed, so the captcha id is also
// burned in Redis; without Redis the check fails closed.
func (a *App) consumeCaptcha(w http.ResponseWriter, r *http.Request, answer string) bool {
	session, _ := a.SessionStore.Get(r, "vulfixx-session")
	expected, _ := getSessionInt(session.Values["captcha_answer"])
	id, _ := session.Values["captcha_id"].(string)
	actual, _ := strconv.Atoi(answer)
	delete(session.Values, "captcha_answer")
	delete(session.Values, "captcha_id")
	_ = session.Save(r, w)
	if expected == 0 || a.Redis == nil {
		return false
	}
	issued, _, ok := strings.Cut(id, ".")
	issuedAt, err := strconv.ParseInt(issued, 10, 64)
	if !ok || err != nil || time.Since(time.Unix(issuedAt, 0)) > captchaTTL {
		return false
	}
	// Burn the id before checking the answer: a replayed CookieStore cookie must
	// not get a second try after a wrong answer.
	fresh, err := a.Redis.SetNX(r.Context(), "captcha_used:"+id, 1, captchaTTL).Result()
	if err != nil {
		log.Printf("Captcha: cannot record use, rejecting: %v", err)
		return false
	}
	return fresh && actual == expected
}

// ResendVerificationInlineHandler handles AJAX "resend verification" requests
// triggered from the login-page banner shown to unverified users. The endpoint
// is unauthenticated, so it requires the same captcha and per-IP/per-email
// rate limits as ResendVerificationHandler, and always returns a generic
// message so it cannot be used to enumerate accounts.
func (a *App) ResendVerificationInlineHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		a.SendResponse(w, r, false, "", "", "Method not allowed")
		return
	}
	if err := r.ParseForm(); err != nil {
		a.SendResponse(w, r, false, "", "", "Invalid form")
		return
	}

	email := auth.NormalizeEmail(r.FormValue("email"))
	const genericMsg = "If this email is registered and unverified, a new verification link has been sent."

	// Per-IP rate limit (shared budget with the captcha resend page): 5 / hour.
	if limited, _ := a.reserveAttempts(r.Context(), time.Hour, []string{resendIPKey(a.GetClientIP(r))}, []int{resendIPMaxAttempts}); limited {
		a.SendResponse(w, r, true, genericMsg, "", "")
		return
	}

	if !a.consumeCaptcha(w, r, r.FormValue("captcha")) {
		a.SendResponse(w, r, false, "", "", "Invalid captcha answer")
		return
	}

	// Invalid email: pretend success to avoid leaking anything.
	if err := Validate.Var(email, "required,email"); err != nil {
		a.SendResponse(w, r, true, genericMsg, "", "")
		return
	}

	if limited, _ := a.reserveVerificationMail(r, email); limited {
		a.SendResponse(w, r, true, genericMsg, "", "")
		return
	}

	// The as-typed address lets an exact-case account win over a case duplicate.
	userID, token, oldToken, oldLastResend, err := auth.ResendVerificationToken(r.Context(), r.FormValue("email"))
	if err != nil {
		// Already verified, unknown email, or still in backoff — generic response.
		a.SendResponse(w, r, true, genericMsg, "", "")
		return
	}

	payload, err := json.Marshal(map[string]string{"email": email, "token": token})
	if err != nil {
		a.rollbackResend(r, userID, oldToken, oldLastResend)
		a.SendResponse(w, r, true, genericMsg, "", "")
		return
	}

	var enqueueErr error
	if a.AsynqClient != nil {
		task := asynq.NewTask("task:email_verification", payload)
		_, enqueueErr = a.AsynqClient.EnqueueContext(r.Context(), task)
	} else {
		enqueueErr = errNoAsynqClient
	}
	if enqueueErr != nil {
		a.rollbackResend(r, userID, oldToken, oldLastResend)
		a.SendResponse(w, r, true, genericMsg, "", "")
		return
	}

	a.SendResponse(w, r, true, genericMsg, "", "")
}

func (a *App) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, err := a.SessionStore.Get(r, "vulfixx-session")
	if err != nil {
		log.Printf("Error getting session: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	session.Options.MaxAge = -1
	if err := session.Save(r, w); err != nil {
		log.Printf("Error saving session: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	// Only now: a session that could not be deleted must stay revocable.
	if userID, ok := getSessionInt(session.Values["user_id"]); ok {
		a.untrackSession(r.Context(), userID, session.ID)
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

// confirmLinkToken handles the GET half of an emailed link: it renders a page
// whose button POSTs the token back, and returns "" so the caller stops. Mail
// gateways and link scanners prefetch URLs, so a GET must never consume a token.
// On POST it returns the submitted token. page is the data of confirm_action.html.
func (a *App) confirmLinkToken(w http.ResponseWriter, r *http.Request, page map[string]interface{}) string {
	token := r.URL.Query().Get("token")
	if r.Method == http.MethodPost {
		token = r.FormValue("token")
	}
	if token == "" {
		http.Error(w, "Missing token", http.StatusBadRequest)
		return ""
	}
	page["Token"] = token
	if r.Method != http.MethodPost {
		a.RenderTemplate(w, r, "confirm_action.html", page)
		return ""
	}
	return token
}

func (a *App) VerifyEmailHandler(w http.ResponseWriter, r *http.Request) {
	page := map[string]interface{}{
		"PostURL":     "/verify-email",
		"Prompt":      "Enter the password you registered with to verify this email address. If you did not register, close this page.",
		"AskPassword": true,
	}
	token := a.confirmLinkToken(w, r, page)
	if token == "" {
		return
	}

	// A wrong password here counts like a failed login from this network.
	rlKey := loginIPFailureKey(a.GetClientIP(r))
	if limited, _ := a.reserveAttempts(r.Context(), loginFailureWindow, []string{rlKey}, []int{loginIPMaxFailures}); limited {
		page["Error"] = "Too many attempts. Please try again in 15 minutes."
		a.RenderTemplate(w, r, "confirm_action.html", page)
		return
	}
	err := auth.VerifyEmail(r.Context(), token, r.FormValue("password"))
	if errors.Is(err, auth.ErrWrongPassword) {
		page["Error"] = "This is not the password of the latest registration for this address. If you forgot it, or someone else registered your address, register again to get a new link."
		a.RenderTemplate(w, r, "confirm_action.html", page)
		return
	}
	a.refundAttempts(r.Context(), rlKey)
	if err != nil {
		http.Error(w, "Invalid or expired token", http.StatusBadRequest)
		return
	}

	a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": "Email verified successfully! You can now login."})
}

func (a *App) ConfirmEmailChangeHandler(w http.ResponseWriter, r *http.Request) {
	token := a.confirmLinkToken(w, r, map[string]interface{}{
		"PostURL": "/confirm-email-change",
		"Prompt":  "Confirm the change of this account's email address.",
	})
	if token == "" {
		return
	}

	confirmed, _, confirmedUserID, err := auth.ConfirmEmailChange(r.Context(), token)
	if err != nil {
		http.Error(w, "Invalid or expired token", http.StatusBadRequest)
		return
	}

	if confirmed {
		// The login identifier changed: sign out every existing session.
		a.RevokeUserSessions(r.Context(), confirmedUserID, "")
		a.LogActivity(r.Context(), confirmedUserID, "email_change", "Successfully changed email", a.GetClientIP(r), r.UserAgent())
		a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": "Email changed successfully! Please login with your new email."})
	} else {
		a.RenderTemplate(w, r, "login.html", map[string]interface{}{"Message": "Email change half-confirmed. Please confirm on the other email address as well."})
	}
}

func (a *App) CaptchaHandler(w http.ResponseWriter, r *http.Request) {
	if a.Redis != nil {
		clientIP := a.GetClientIP(r)
		redisKey := fmt.Sprintf("captcha_limit:%s", rateLimitSubject(clientIP))
		count, err := a.Redis.Incr(r.Context(), redisKey).Result()
		if err == nil {
			if count == 1 {
				_, _ = a.Redis.Expire(r.Context(), redisKey, 60*time.Second).Result()
			}
			if count > 10 {
				http.Error(w, "Too many captcha requests. Please wait a minute.", http.StatusTooManyRequests)
				return
			}
		}
	}

	n1, _ := rand.Int(rand.Reader, big.NewInt(9))
	n2, _ := rand.Int(rand.Reader, big.NewInt(9))
	v1 := int(n1.Int64()) + 1
	v2 := int(n2.Int64()) + 1

	if os.Getenv("GO_ENV") == "test" {
		v1 = 5
		v2 = 5
	}

	sum := v1 + v2

	captchaID, err := newCaptchaID()
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	session, _ := a.SessionStore.Get(r, "vulfixx-session")
	session.Values["captcha_answer"] = sum
	session.Values["captcha_id"] = captchaID
	_ = session.Save(r, w)

	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")

	// Generate a simple SVG with some noise
	svg := fmt.Sprintf(`
		<svg width="120" height="40" xmlns="http://www.w3.org/2000/svg">
			<rect width="100%%" height="100%%" fill="#1a1a1a" rx="8" />
			<text x="50%%" y="55%%" dominant-baseline="middle" text-anchor="middle" font-family="monospace" font-weight="bold" font-size="18" fill="#00f2fe">
				%d + %d = ?
			</text>
			<!-- Noise -->
			<line x1="10" y1="20" x2="110" y2="15" stroke="#ffffff11" stroke-width="1" />
			<line x1="20" y1="30" x2="100" y2="10" stroke="#ffffff11" stroke-width="1" />
			<circle cx="20" cy="10" r="1" fill="#ffffff22" />
			<circle cx="80" cy="30" r="1" fill="#ffffff22" />
			<circle cx="50" cy="35" r="1" fill="#ffffff22" />
		</svg>
	`, v1, v2)

	_, _ = w.Write([]byte(strings.TrimSpace(svg)))
}

func (a *App) CompleteOnboardingHandler(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.GetActiveUserID(r)
	if !ok {
		a.SendResponse(w, r, false, "", "", "Unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		a.SendResponse(w, r, false, "", "", "Method not allowed")
		return
	}

	var isTOTPEnabled bool
	err := a.Pool.QueryRow(r.Context(), "SELECT is_totp_enabled FROM users WHERE id = $1", userID).Scan(&isTOTPEnabled)
	if err != nil {
		log.Printf("Error checking user TOTP: %v", err)
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}
	if !isTOTPEnabled {
		a.SendResponse(w, r, false, "", "", "You must enable Multi-Factor Authentication (TOTP) to complete onboarding.")
		return
	}

	_, err = a.Pool.Exec(r.Context(), "UPDATE users SET onboarding_completed = TRUE WHERE id = $1", userID)
	if err != nil {
		log.Printf("Error completing onboarding: %v", err)
		a.SendResponse(w, r, false, "", "", "Internal server error")
		return
	}

	a.SendResponse(w, r, true, "Welcome to Vulfixx!", "", "")
}

func (a *App) ErrorReportHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Limit request body to 8KB
	r.Body = http.MaxBytesReader(w, r.Body, 8192)

	type FrontendError struct {
		Message   string `json:"message"`
		Type      string `json:"type"`
		URL       string `json:"url"`
		Stack     string `json:"stack"`
		UserAgent string `json:"userAgent"`
	}

	var req FrontendError
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Truncate fields to safe lengths
	truncate := func(s string, limit int) string {
		if len(s) > limit {
			return s[:limit] + "..."
		}
		return s
	}

	msg := truncate(sanitizeForLog(req.Message), 1000)
	errType := truncate(sanitizeForLog(req.Type), 100)
	url := truncate(sanitizeForLog(req.URL), 500)

	// Compute fingerprint SHA-256 of message + type + url to identify duplicates
	hashInput := fmt.Sprintf("%s:%s:%s", errType, msg, url)
	hasher := sha256.New()
	hasher.Write([]byte(hashInput))
	fingerprint := hex.EncodeToString(hasher.Sum(nil))

	throttled := false
	if a.Redis != nil {
		clientIP := a.GetClientIP(r)
		redisKey := fmt.Sprintf("err_limit:%s:%s", clientIP, fingerprint)
		count, err := a.Redis.Incr(r.Context(), redisKey).Result()
		if err == nil {
			if count == 1 {
				_, _ = a.Redis.Expire(r.Context(), redisKey, 60*time.Second).Result()
			}
			if count > 5 {
				throttled = true
			}
		}
	}

	if throttled {
		log.Printf("FRONTEND ERROR THROTTLED (IP rate-limit matched): [%s] at %s", errType, url)
		w.WriteHeader(http.StatusOK)
		return
	}

	log.Printf("FRONTEND ERROR: [%s] %s at %s", errType, msg, url)

	// This endpoint is unauthenticated, so cap how many reports per minute are
	// forwarded to Sentry overall (not just per IP/fingerprint) to prevent
	// quota exhaustion and noise from rotating clients.
	if a.Redis != nil {
		count, err := a.Redis.Incr(r.Context(), "err_sentry_global").Result()
		if err != nil {
			return
		}
		if count == 1 {
			_, _ = a.Redis.Expire(r.Context(), "err_sentry_global", time.Minute).Result()
		}
		if count > frontendErrorSentryPerMinute {
			return
		}
	}
	sentry.CaptureMessage(fmt.Sprintf("Frontend Error: %s", msg))
}

// rollbackResend restores the previous verification token after a failed send;
// a failure leaves the user waiting out the resend backoff, so it is logged.
func (a *App) rollbackResend(r *http.Request, userID int, oldToken string, oldLastResend *time.Time) {
	if err := auth.RollbackResend(r.Context(), userID, oldToken, oldLastResend); err != nil {
		// #nosec G706 -- userID is an integer, err is a DB error
		log.Printf("Error rolling back verification resend for user %d: %v", userID, err)
	}
}
