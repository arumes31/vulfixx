package web

import (
	"context"
	"cve-tracker/internal/auth"
	"cve-tracker/internal/config"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

const (
	// loginIPMaxFailures caps failed password/TOTP attempts per client network.
	loginIPMaxFailures = 5
	// loginAccountMaxFailures caps failed password attempts per account across
	// all client addresses, so a distributed attacker cannot reset the budget by
	// rotating IPs.
	loginAccountMaxFailures = 10
	// totpAccountMaxFailures caps failed second-factor attempts per account.
	totpAccountMaxFailures = 5
	// reauthMaxFailures caps failed password/TOTP re-authentication attempts of a
	// signed-in user on the settings forms.
	reauthMaxFailures = 5
	// emailChangeMaxPerHour caps confirmation mails one user can trigger.
	emailChangeMaxPerHour = 3
	// maxOwnedTeams caps teams one user can create (team names are globally unique).
	maxOwnedTeams      = 10
	loginFailureWindow = 15 * time.Minute
	// preAuthMaxAttempts bounds TOTP guesses within one pre-auth session; once
	// exceeded the user has to re-enter the password.
	preAuthMaxAttempts = 5
	// regMaxAttempts bounds registration POSTs per client network per hour,
	// counting failed captcha/validation attempts as well as successes.
	regMaxAttempts = 10
	// frontendErrorSentryPerMinute caps unauthenticated /api/errors reports
	// forwarded to Sentry across all clients.
	frontendErrorSentryPerMinute = 30
)

// errAuthStoreUnavailable is returned when the Redis-backed brute-force
// counters cannot be read. Auth endpoints fail closed in that case.
var errAuthStoreUnavailable = errors.New("authentication temporarily unavailable")

// rateLimitSubject normalizes a client IP for rate-limit keys. IPv6 clients are
// keyed by their /64 so one end-user allocation cannot mint a fresh budget per
// address; IPv4 (and unparseable values) are returned unchanged.
func rateLimitSubject(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return ip
	}
	return prefix.String()
}

func loginIPFailureKey(clientIP string) string {
	return "login_failures:" + rateLimitSubject(clientIP)
}

// loginAccountFailureKey is derived from the submitted email (not the user ID)
// so unknown and known accounts behave identically and cannot be enumerated.
func loginAccountFailureKey(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return "login_failures_acct:" + hex.EncodeToString(sum[:])
}

// A login device is a browser that already entered the right password for an
// account. It is only held to the per-IP limit, so an attacker who fails the
// account-wide limit on purpose cannot lock the real user out.
const (
	loginDeviceCookie = "vfx_login_device"
	loginDeviceTTL    = 90 * 24 * time.Hour
)

func loginDeviceKey(token string) string {
	return "login_device:" + token
}

// loginDeviceUserID returns the account a login with this email reaches, picked
// like auth.Login does when emails differ only by case.
func (a *App) loginDeviceUserID(ctx context.Context, email string) (int, bool) {
	var id int
	err := a.Pool.QueryRow(ctx, "SELECT id FROM users WHERE lower(email) = $1 ORDER BY (email = $2) DESC, id LIMIT 1",
		auth.NormalizeEmail(email), strings.TrimSpace(email)).Scan(&id)
	return id, err == nil
}

// isLoginDevice reports whether this browser holds a device token for the
// account the email reaches. Tokens are bound to the user ID, so a re-registered
// or case-colliding address does not inherit them.
func (a *App) isLoginDevice(r *http.Request, email string) bool {
	c, err := r.Cookie(loginDeviceCookie)
	if err != nil || a.Redis == nil || len(c.Value) != 64 {
		return false
	}
	stored, err := a.Redis.Get(r.Context(), loginDeviceKey(c.Value)).Result()
	if err != nil {
		return false
	}
	id, ok := a.loginDeviceUserID(r.Context(), email)
	return ok && stored == strconv.Itoa(id)
}

// rememberLoginDevice marks this browser as a login device of the user.
func (a *App) rememberLoginDevice(w http.ResponseWriter, r *http.Request, userID int) {
	if a.Redis == nil {
		return
	}
	if c, err := r.Cookie(loginDeviceCookie); err == nil {
		if v, err := a.Redis.Get(r.Context(), loginDeviceKey(c.Value)).Result(); err == nil && v == strconv.Itoa(userID) {
			return
		}
	}
	token, err := auth.GenerateToken()
	if err != nil {
		return
	}
	if err := a.Redis.Set(r.Context(), loginDeviceKey(token), strconv.Itoa(userID), loginDeviceTTL).Err(); err != nil {
		log.Printf("Redis error saving login device: %v", err)
		return
	}
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure follows SECURE_COOKIE like the session cookie; HttpOnly and SameSite are set
		Name:     loginDeviceCookie,
		Value:    token,
		Path:     "/login",
		MaxAge:   int(loginDeviceTTL.Seconds()),
		HttpOnly: true,
		Secure:   config.AppConfig.SecureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

func settingsFailureKey(userID int) string {
	return fmt.Sprintf("settings_failures:%d", userID)
}

func totpAccountFailureKey(userID int) string {
	return fmt.Sprintf("totp_failures:%d", userID)
}

// attemptIncrScript increments a counter and starts its window on the first
// hit in one step, so a key can never be left without a TTL.
var attemptIncrScript = redis.NewScript(`
local n = redis.call('INCR', KEYS[1])
if n == 1 then
	redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return n
`)

// attemptRefundScript gives one attempt back without resurrecting an expired
// key (a plain DECR would recreate it at -1 with no TTL).
var attemptRefundScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 1 then
	return redis.call('DECR', KEYS[1])
end
return 0
`)

// reserveAttempts counts this attempt against every key before the slow check
// runs, so concurrent requests cannot all pass a stale read. It reports limited
// when any counter is over its limit (limits[i] applies to keys[i]); such an
// attempt is refunded. Redis errors fail closed with errAuthStoreUnavailable.
// Keys are incremented one by one (not in one script) so they may live on
// different Redis Cluster slots.
func (a *App) reserveAttempts(ctx context.Context, window time.Duration, keys []string, limits []int) (bool, error) {
	if a.Redis == nil {
		return false, nil
	}
	limited := false
	for i, key := range keys {
		n, err := attemptIncrScript.Run(ctx, a.Redis, []string{key}, window.Milliseconds()).Int()
		if err != nil {
			log.Printf("Redis error counting attempt for %s: %v", key, err) // #nosec G706 -- key is built from hashed/normalized values
			a.refundAttempts(ctx, keys[:i]...)
			return true, errAuthStoreUnavailable
		}
		if n > limits[i] {
			limited = true
		}
	}
	if limited {
		a.refundAttempts(ctx, keys...)
	}
	return limited, nil
}

// refundAttempts returns attempts reserved by reserveAttempts, e.g. after a
// correct password, so successes do not eat a shared per-network budget.
func (a *App) refundAttempts(ctx context.Context, keys ...string) {
	if a.Redis == nil {
		return
	}
	for _, key := range keys {
		if err := attemptRefundScript.Run(ctx, a.Redis, []string{key}).Err(); err != nil {
			log.Printf("Redis error refunding attempt for %s: %v", key, err) // #nosec G706 -- key is built from hashed/normalized values
		}
	}
}

func (a *App) clearFailures(ctx context.Context, keys ...string) {
	if a.Redis == nil {
		return
	}
	a.Redis.Del(ctx, keys...)
}

// totpReplayScript atomically accepts a TOTP time step only if it is strictly
// greater than the last accepted step for the user.
var totpReplayScript = redis.NewScript(`
local last = tonumber(redis.call('GET', KEYS[1]) or '-1')
if tonumber(ARGV[1]) <= last then
	return 0
end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
return 1
`)

const totpPeriod = 30

var totpValidateOpts = totp.ValidateOpts{Period: totpPeriod, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}

// matchTOTPCounter returns the time step a code is valid for, honoring the
// usual +/-1 step skew, or false when the code does not match.
func matchTOTPCounter(code, secret string, now time.Time) (int64, bool) {
	// An empty secret is a valid HMAC key: codes for it can be computed by anyone.
	// It is what an undecryptable stored secret turns into, so fail closed.
	if secret == "" {
		return 0, false
	}
	period := int64(totpPeriod)
	current := now.Unix() / period
	matched := int64(-1)
	for skew := int64(-1); skew <= 1; skew++ {
		counter := current + skew
		expected, err := totp.GenerateCodeCustom(secret, time.Unix(counter*period, 0).UTC(), totpValidateOpts)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			matched = counter
		}
	}
	return matched, matched >= 0
}

// consumeTOTP validates a TOTP code and marks its time step as used, so the same
// (or an older) code cannot be replayed for another login.
func (a *App) consumeTOTP(ctx context.Context, userID int, code, secret string) (bool, error) {
	counter, ok := matchTOTPCounter(code, secret, a.Now())
	if !ok {
		return false, nil
	}
	if a.Redis == nil {
		return true, nil
	}
	key := fmt.Sprintf("totp_last_step:%d", userID)
	res, err := totpReplayScript.Run(ctx, a.Redis, []string{key}, counter, int((5 * time.Minute).Seconds())).Int()
	if err != nil {
		log.Printf("Redis error recording TOTP step: %v", err)
		return false, errAuthStoreUnavailable
	}
	return res == 1, nil
}
