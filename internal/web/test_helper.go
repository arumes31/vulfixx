package web

import (
	"fmt"
	"html/template"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gorilla/sessions"
	"github.com/hibiken/asynq"
	"github.com/pashagolub/pgxmock/v6"
	"github.com/redis/go-redis/v9"
)

var (
	sharedTemplates     map[string]*template.Template
	sharedTemplatesOnce sync.Once
	sharedMiniRedis     *miniredis.Miniredis
	sharedMiniRedisOnce sync.Once
	nextRedisDB         atomic.Int32
)

func getSharedTemplates(a *App) map[string]*template.Template {
	sharedTemplatesOnce.Do(func() {
		sharedTemplates = make(map[string]*template.Template)
		funcs := a.GetTemplateFuncs()
		templateDir := findTemplatesDir()
		if templateDir == "" {
			return
		}

		baseFile := filepath.Join(templateDir, "base.html")
		files, err := filepath.Glob(filepath.Join(templateDir, "*.html"))
		if err != nil {
			return
		}

		for _, file := range files {
			name := filepath.Base(file)
			if name == "base.html" {
				continue
			}
			tmpl, err := template.New(name).Funcs(funcs).ParseFiles(baseFile, file)
			if err != nil {
				continue
			}
			sharedTemplates[name] = tmpl
		}
	})

	res := make(map[string]*template.Template, len(sharedTemplates))
	for k, v := range sharedTemplates {
		if cloned, err := v.Clone(); err == nil {
			res[k] = cloned
		} else {
			res[k] = v
		}
	}
	return res
}

// getSharedMiniRedis returns the package-wide miniredis plus a logical DB reserved
// for this test, so apps with overlapping lifetimes (e.g. parent test and subtest)
// never see or flush each other's keys.
func getSharedMiniRedis(t *testing.T) (*miniredis.Miniredis, int) {
	t.Helper()
	sharedMiniRedisOnce.Do(func() {
		var err error
		sharedMiniRedis, err = miniredis.Run()
		if err != nil {
			panic(fmt.Sprintf("failed to start shared miniredis: %v", err))
		}
	})
	// shortcut: DBs are reused after 16 setups, fine unless 16 apps are alive at once.
	db := int(nextRedisDB.Add(1) % 16)
	t.Cleanup(func() { sharedMiniRedis.DB(db).FlushDB() })
	return sharedMiniRedis, db
}

type MockMailer struct {
	SentEmails []struct {
		To      string
		Subject string
		Body    string
	}
}

func (m *MockMailer) SendEmail(to, subject, body string) error {
	m.SentEmails = append(m.SentEmails, struct {
		To      string
		Subject string
		Body    string
	}{to, subject, body})
	return nil
}

func setupTestApp(t *testing.T, mock pgxmock.PgxPoolIface) *App {
	t.Helper()
	// Locate the templates/ directory
	if dir := findTemplatesDir(); dir == "" {
		t.Fatalf("could not find templates directory")
	}

	mr, db := getSharedMiniRedis(t)

	redisClient := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
		DB:   db,
	})
	t.Cleanup(func() { _ = redisClient.Close() })
	asynqClient := asynq.NewClient(asynq.RedisClientOpt{Addr: mr.Addr(), DB: db})
	t.Cleanup(func() { _ = asynqClient.Close() })

	app := NewApp(mock, redisClient, sessions.NewCookieStore([]byte("test-secret")), &MockMailer{})
	app.AsynqClient = asynqClient
	app.captchaOperand = func() int { return 5 }
	app.TemplateMu.Lock()
	app.TemplateMap = getSharedTemplates(app)
	app.TemplateMu.Unlock()

	return app
}

func setSessionUser(t *testing.T, app *App, r *http.Request, userID int, isAdmin bool) {
	session, err := app.SessionStore.Get(r, "vulfixx-session")
	if err != nil {
		t.Fatalf("failed to get session: %v", err)
	}
	session.Values["user_id"] = userID
	session.Values["login_at"] = app.Now().Unix()
	session.Values["is_admin"] = isAdmin
	rr := httptest.NewRecorder()
	err = session.Save(r, rr)
	if err != nil {
		t.Fatalf("failed to save session: %v", err)
	}
	for _, cookie := range rr.Result().Cookies() {
		r.AddCookie(cookie)
	}
}

func expectBaseQueries(mock pgxmock.PgxPoolIface, userID int) {
	if userID <= 0 {
		return
	}
	// 1. Onboarding status query in RenderTemplate
	mock.ExpectQuery(regexp.QuoteMeta("SELECT onboarding_completed FROM users WHERE id = $1")).
		WithArgs(userID).
		WillReturnRows(pgxmock.NewRows([]string{"onboarding_completed"}).AddRow(true))

	// 2. Sub count query in RenderTemplate
	mock.ExpectQuery(regexp.QuoteMeta("SELECT COUNT(*) FROM user_subscriptions WHERE user_id = $1")).
		WithArgs(userID).
		WillReturnRows(pgxmock.NewRows([]string{"count"}).AddRow(1))

	// 3. Team list query in RenderTemplate
	mock.ExpectQuery("(?is)SELECT t.id, t.name FROM teams t").
		WithArgs(userID).
		WillReturnRows(pgxmock.NewRows([]string{"id", "name"}).AddRow(1, "Team1"))
}

func setupTestServerFull(t *testing.T, mock pgxmock.PgxPoolIface) (*httptest.Server, *App, *http.Client) {
	app := setupTestApp(t, mock)

	r := http.NewServeMux()
	r.HandleFunc("/", app.IndexHandler)
	r.HandleFunc("/login", app.LoginHandler)
	r.HandleFunc("/register", app.RegisterHandler)
	r.HandleFunc("/captcha", app.CaptchaHandler)
	r.Handle("/dashboard", app.AuthMiddleware(http.HandlerFunc(app.DashboardHandler)))
	r.Handle("/subscriptions", app.AuthMiddleware(http.HandlerFunc(app.SubscriptionsHandler)))
	r.Handle("/settings", app.AuthMiddleware(http.HandlerFunc(app.SettingsHandler)))
	r.Handle("/activity", app.AuthMiddleware(http.HandlerFunc(app.ActivityLogHandler)))
	r.Handle("/alerts", app.AuthMiddleware(http.HandlerFunc(app.AlertHistoryHandler)))

	ts := httptest.NewServer(r)
	t.Cleanup(ts.Close)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return ts, app, client
}

func setupTestServer(t *testing.T, mock pgxmock.PgxPoolIface) (*httptest.Server, *App, *http.Client) {
	return setupTestServerFull(t, mock)
}
