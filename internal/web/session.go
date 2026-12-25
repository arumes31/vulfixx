package web

import (
	"context"
	"cve-tracker/internal/db"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/sessions"
	"github.com/rbcervilla/redisstore/v9"
	"github.com/redis/go-redis/v9"
)

var store sessions.Store

// sessionMaxAge mirrors the MaxAge configured on both stores below. regenerateSession
// has to restore it explicitly after expiring a session, so it lives here next to the
// values it must stay in step with.
const sessionMaxAge = 86400 * 7

// sessionMaxLifetime ends a session this long after its login, however active it is.
// The user_sessions set expires after the same time without a login, so every session
// that is still valid can be found and revoked.
const sessionMaxLifetime = 30 * 24 * time.Hour

const sessionKeyPrefix = "vulfixx_session:"

var errSessionRevoked = errors.New("session was revoked or has expired")

// revocableStore keeps a deleted session deleted. redisstore writes unconditionally, so
// a request that loaded its session before a revocation would write it back, signed in.
type revocableStore struct {
	*redisstore.RedisStore
	client redis.UniversalClient
}

func (s *revocableStore) Get(r *http.Request, name string) (*sessions.Session, error) {
	return sessions.GetRegistry(r).Get(s, name)
}

func (s *revocableStore) New(r *http.Request, name string) (*sessions.Session, error) {
	session, err := s.RedisStore.New(r, name)
	if session.IsNew {
		// No data for the cookie's id: never create a key under an id the client chose,
		// it would let a concurrent request save the revoked session under it again.
		session.ID = ""
	}
	return session, err
}

func (s *revocableStore) Save(r *http.Request, w http.ResponseWriter, session *sessions.Session) error {
	if session.IsNew || session.Options.MaxAge <= 0 {
		if err := s.RedisStore.Save(r, w, session); err != nil {
			return err
		}
		session.IsNew = false
		return nil
	}
	b, err := redisstore.GobSerializer{}.Serialize(session)
	if err != nil {
		return err
	}
	// XX: only overwrite, never recreate.
	saved, err := s.client.SetXX(r.Context(), sessionKeyPrefix+session.ID, b, time.Duration(session.Options.MaxAge)*time.Second).Result()
	if err != nil {
		return err
	}
	if !saved {
		return errSessionRevoked
	}
	cookie := sessions.NewCookie(session.Name(), session.ID, session.Options) // #nosec G124 -- copies Secure, HttpOnly and SameSite from the store options
	cookie.Secure = session.Options.Secure                                    // NewCookie copies it too, but CodeQL cannot see that
	http.SetCookie(w, cookie)
	return nil
}

// regenerateSession rotates the session identifier after a successful authentication.
// That is what stops an attacker who planted a session ID before login from riding the
// same ID into the authenticated session.
//
// It exists because the obvious spelling does not work. gorilla's per-request registry
// caches sessions by name, so this:
//
//	session.Options.MaxAge = -1
//	session.Save(r, w)
//	newSession, _ := store.Get(r, name)   // returns the SAME *sessions.Session
//
// hands back the object that was just marked for deletion, still carrying MaxAge = -1.
// Saving it emits a second deletion cookie instead of establishing a session, and the
// user is bounced straight back to the login page.
//
// Rotating in place avoids the registry entirely. The first save removes the old record
// from the store and expires its cookie; clearing ID makes the store mint a fresh one,
// so the caller's subsequent Save writes a genuinely new session.
func regenerateSession(r *http.Request, w http.ResponseWriter, session *sessions.Session) error {
	session.Options.MaxAge = -1
	if err := session.Save(r, w); err != nil {
		return err
	}

	// Without clearing ID the "new" session would reuse the identifier just
	// invalidated, which is exactly the fixation this is meant to prevent.
	session.ID = ""
	session.Values = make(map[interface{}]interface{})
	session.Options.MaxAge = sessionMaxAge
	session.IsNew = true
	return nil
}

func InitSession(key []byte, secure bool) sessions.Store {
	s := sessions.NewCookieStore(key)
	s.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   86400 * 7,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
	store = s // Keep global for now to avoid breaking everything at once
	return s
}

func InitRedisSession(client db.RedisProvider, key []byte, secure bool) (sessions.Store, error) {
	if client == nil {
		return nil, errors.New("redis client is nil")
	}
	rClient, ok := client.(redis.UniversalClient)
	if !ok {
		return nil, errors.New("invalid redis client type")
	}

	rs, err := redisstore.NewRedisStore(context.Background(), rClient)
	if err != nil {
		return nil, err
	}

	rs.KeyPrefix(sessionKeyPrefix)
	rs.Options(sessions.Options{
		Path:     "/",
		MaxAge:   86400 * 7,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})

	store = &revocableStore{RedisStore: rs, client: rClient}
	return store, nil
}

func GetSessionStore() sessions.Store {
	return store
}

func getSessionInt(v any) (int, bool) {
	if v == nil {
		return 0, false
	}
	switch val := v.(type) {
	case int:
		return val, true
	case int64:
		return int(val), true
	case float64:
		return int(val), true
	case float32:
		return int(val), true
	}
	return 0, false
}

func getSessionInt64(v any) (int64, bool) {
	if v == nil {
		return 0, false
	}
	switch val := v.(type) {
	case int:
		return int64(val), true
	case int64:
		return val, true
	case float64:
		return int64(val), true
	case float32:
		return int64(val), true
	}
	return 0, false
}

func (a *App) GetActiveUserID(r *http.Request) (int, bool) {
	if a.SessionStore == nil {
		return 0, false
	}
	session, err := a.SessionStore.Get(r, "vulfixx-session")
	if err != nil {
		return 0, false
	}
	// Sessions from before login_at existed have none and must sign in again.
	loginAt, ok := getSessionInt64(session.Values["login_at"])
	if !ok || a.Now().Sub(time.Unix(loginAt, 0)) > sessionMaxLifetime {
		return 0, false
	}
	return getSessionInt(session.Values["user_id"])
}

func (a *App) GetActiveTeamID(r *http.Request) (int, bool) {
	if a.SessionStore == nil {
		return 0, false
	}
	session, err := a.SessionStore.Get(r, "vulfixx-session")
	if err != nil {
		return 0, false
	}
	return getSessionInt(session.Values["team_id"])
}

func (a *App) SetActiveTeamID(w http.ResponseWriter, r *http.Request, teamID int, teamName string) error {
	if a.SessionStore == nil {
		return errors.New("session store not initialized")
	}
	session, err := a.SessionStore.Get(r, "vulfixx-session")
	if err != nil {
		log.Printf("SetActiveTeamID error getting session: %v", err)
		return err
	}
	session.Values["team_id"] = teamID
	session.Values["team_name"] = teamName
	if err := session.Save(r, w); err != nil {
		log.Printf("SetActiveTeamID error saving session: %v", err)
		return err
	}
	return nil
}

func (a *App) IsAdmin(r *http.Request) bool {
	if a.SessionStore == nil {
		return false
	}
	session, err := a.SessionStore.Get(r, "vulfixx-session")
	if err != nil {
		return false
	}
	isAdmin, ok := session.Values["is_admin"].(bool)
	return ok && isAdmin
}

// EnforceConcurrentSessions caps a user's active concurrent sessions to 3, evicting the oldest session.
func (a *App) EnforceConcurrentSessions(ctx context.Context, userID int, sessionID string) {
	if a.Redis == nil || sessionID == "" {
		return
	}
	// ⚡ Bolt: Using strconv and concatenation instead of fmt.Sprintf to reduce allocation and reflection overhead
	key := "user_sessions:" + strconv.Itoa(userID)
	now := time.Now().Unix()
	ctx = context.WithoutCancel(ctx) // a client that disconnects must not leave an untracked session

	// Add/update current session ID with timestamp score
	if err := a.Redis.ZAdd(ctx, key, redis.Z{Score: float64(now), Member: sessionID}).Err(); err != nil {
		// Nothing could revoke an untracked session, so it must not live on.
		// #nosec G706 -- userID is an integer
		log.Printf("Error tracking session of user %d, ending it: %v", userID, err)
		a.Redis.Del(ctx, sessionKeyPrefix+sessionID)
		return
	}

	// Expire the user sessions ZSet key after 30 days of inactivity to prevent Redis memory leaks
	_, _ = a.Redis.Expire(ctx, key, sessionMaxLifetime).Result()

	// Get total session count
	count, err := a.Redis.ZCard(ctx, key).Result()
	if err != nil {
		return
	}

	maxSessions := 3
	if count > int64(maxSessions) {
		// Fetch oldest session IDs (from index 0 to count - maxSessions - 1)
		oldSessions, err := a.Redis.ZRange(ctx, key, 0, count-int64(maxSessions)-1).Result()
		if err == nil {
			for _, oldSessionID := range oldSessions {
				a.endSession(ctx, key, oldSessionID)
			}
		}
	}
}

// RevokeUserSessions deletes every tracked Redis session of a user except
// keepSessionID (pass "" to revoke all of them). It is called after credential
// or account changes so a hijacked session does not outlive a password reset.
func (a *App) RevokeUserSessions(ctx context.Context, userID int, keepSessionID string) {
	if a.Redis == nil {
		return
	}
	// ⚡ Bolt: Using strconv and concatenation instead of fmt.Sprintf to reduce allocation and reflection overhead
	key := "user_sessions:" + strconv.Itoa(userID)
	ctx = context.WithoutCancel(ctx) // the password is already changed: finish even if the client is gone
	sessionIDs, err := a.Redis.ZRange(ctx, key, 0, -1).Result()
	if err != nil {
		// #nosec G706 -- userID is an integer
		log.Printf("Error listing sessions for user %d: %v", userID, err)
		return
	}
	for _, sid := range sessionIDs {
		if sid == keepSessionID {
			continue
		}
		a.endSession(ctx, key, sid)
	}
}

// endSession deletes a session. It stays in the user's set when that fails, so the next
// revocation finds it again.
func (a *App) endSession(ctx context.Context, userSessionsKey, sessionID string) {
	if err := a.Redis.Del(ctx, sessionKeyPrefix+sessionID).Err(); err != nil {
		log.Printf("Error deleting a session of %s: %v", userSessionsKey, err) // #nosec G706 -- the key holds an integer
		return
	}
	_ = a.Redis.ZRem(ctx, userSessionsKey, sessionID).Err()
}

// untrackSession removes a session from the user's concurrent-session set,
// e.g. on logout, so it no longer counts against the session cap.
func (a *App) untrackSession(ctx context.Context, userID int, sessionID string) {
	if a.Redis == nil || sessionID == "" {
		return
	}
	// ⚡ Bolt: Using strconv and concatenation instead of fmt.Sprintf to reduce allocation and reflection overhead
	_, _ = a.Redis.ZRem(ctx, "user_sessions:"+strconv.Itoa(userID), sessionID).Result()
}
