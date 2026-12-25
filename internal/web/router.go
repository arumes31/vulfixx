package web

import (
	"cve-tracker/internal/config"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	csrf "filippo.io/csrf/gorilla"
	sentryhttp "github.com/getsentry/sentry-go/http"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/rs/cors"
)

// maxRequestBody caps every request body; handlers may set a lower limit.
const maxRequestBody = 1 << 20

// Routes initializes the application router and middlewares.
func (app *App) Routes(cfg *config.Config) (http.Handler, error) {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	// The access log prints RequestURI: keep the tokens of feed URLs and emailed links out of it.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Has("token") {
				r.RequestURI = r.URL.EscapedPath()
			}
			next.ServeHTTP(w, r)
		})
	})
	// Deliberately NOT middleware.RealIP. It rewrites r.RemoteAddr from X-Forwarded-For
	// with no trusted-proxy check at all, which is why chi deprecated it. Running it
	// ahead of ProxyMiddleware fully defeated that middleware: ProxyMiddleware decides
	// whether to trust XFF by asking isTrustedProxy(r.RemoteAddr), so once RealIP had
	// overwritten RemoteAddr with a client-supplied value, an attacker could send
	// "X-Forwarded-For: 127.0.0.1", be judged a trusted loopback proxy, and pin their
	// apparent client IP to anything they liked — bypassing rate limiting and poisoning
	// activity logs. ProxyMiddleware below does the same job with the trust check intact.
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	// No route takes uploads. Without a cap, r.FormValue spools an oversized multipart
	// body to temp files that net/http does not remove for a request copied by WithContext.
	r.Use(middleware.RequestSize(maxRequestBody))
	r.Use(app.ProxyMiddleware)
	r.Use(app.SecurityHeadersMiddleware)
	// Every request gets 60s, except the activity stream, which stays open.
	timeout := middleware.Timeout(60 * time.Second)
	r.Use(func(next http.Handler) http.Handler {
		limited := timeout(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == activityStreamPath {
				next.ServeHTTP(w, r)
				return
			}
			limited.ServeHTTP(w, r)
		})
	})

	// Public routes
	r.Method("GET", "/", app.RateLimitMiddleware(http.HandlerFunc(app.IndexHandler)))
	r.Method("GET", "/feed", app.RateLimitMiddleware(http.HandlerFunc(app.RSSFeedHandler)))
	r.Method("GET", "/login", app.RateLimitMiddleware(http.HandlerFunc(app.LoginHandler)))
	r.Method("POST", "/login", app.RateLimitMiddleware(http.HandlerFunc(app.LoginHandler)))
	r.Method("GET", "/register", app.RateLimitMiddleware(http.HandlerFunc(app.RegisterHandler)))
	r.Method("POST", "/register", app.RateLimitMiddleware(http.HandlerFunc(app.RegisterHandler)))
	r.Method("GET", "/resend-verification", app.RateLimitMiddleware(http.HandlerFunc(app.ResendVerificationHandler)))
	r.Method("POST", "/resend-verification", app.RateLimitMiddleware(http.HandlerFunc(app.ResendVerificationHandler)))
	r.Method("POST", "/resend-verification-inline", app.RateLimitMiddleware(http.HandlerFunc(app.ResendVerificationInlineHandler)))
	r.Method("GET", "/captcha", app.RateLimitMiddleware(http.HandlerFunc(app.CaptchaHandler)))
	// GET only shows a confirmation page; the token is consumed by the POST.
	r.Method("GET", "/verify-email", app.RateLimitMiddleware(http.HandlerFunc(app.VerifyEmailHandler)))
	r.Method("POST", "/verify-email", app.RateLimitMiddleware(http.HandlerFunc(app.VerifyEmailHandler)))
	r.Method("GET", "/confirm-email-change", app.RateLimitMiddleware(http.HandlerFunc(app.ConfirmEmailChangeHandler)))
	r.Method("POST", "/confirm-email-change", app.RateLimitMiddleware(http.HandlerFunc(app.ConfirmEmailChangeHandler)))
	r.Method("GET", "/alert-action", app.RateLimitMiddleware(http.HandlerFunc(app.HandleAlertAction)))
	r.Method("POST", "/alert-action", app.RateLimitMiddleware(http.HandlerFunc(app.HandleAlertAction)))
	r.Method("POST", "/logout", app.RateLimitMiddleware(http.HandlerFunc(app.LogoutHandler)))
	r.HandleFunc("/healthz", app.HealthzHandler)
	r.Handle("/readyz", app.RateLimitMiddleware(http.HandlerFunc(app.ReadyzHandler)))
	r.Method("POST", "/api/errors", app.RateLimitMiddleware(http.HandlerFunc(app.ErrorReportHandler)))
	r.Method("POST", "/api/csp-report", app.RateLimitMiddleware(http.HandlerFunc(app.CSPReportHandler)))
	r.Method("GET", "/robots.txt", app.RateLimitMiddleware(http.HandlerFunc(app.RobotsHandler)))
	r.Method("GET", "/sitemap.xml", app.RateLimitMiddleware(http.HandlerFunc(app.SitemapHandler)))
	r.Method("GET", "/cve/{id}", app.RateLimitMiddleware(http.HandlerFunc(app.CVEDetailHandler)))

	// Protected & Admin Routes
	r.Group(func(r chi.Router) {
		r.Use(app.AuthMiddleware)
		r.Handle("/dashboard", app.RateLimitMiddleware(http.HandlerFunc(app.DashboardHandler)))
		r.Method("POST", "/api/status", app.RateLimitMiddleware(http.HandlerFunc(app.UpdateCVEStatusHandler)))
		r.Method("POST", "/api/status/bulk", app.RateLimitMiddleware(http.HandlerFunc(app.BulkUpdateCVEStatusHandler)))
		r.Method("POST", "/api/notes", app.RateLimitMiddleware(http.HandlerFunc(app.UpdateCVENoteHandler)))
		r.Method("GET", "/api/cves", app.RateLimitMiddleware(http.HandlerFunc(app.APICVEsHandler)))
		r.Handle("/subscriptions", app.RateLimitMiddleware(http.HandlerFunc(app.SubscriptionsHandler)))
		r.Method("POST", "/subscriptions", app.RateLimitMiddleware(http.HandlerFunc(app.SubscriptionsHandler)))
		r.Method("POST", "/subscriptions/delete", app.RateLimitMiddleware(http.HandlerFunc(app.DeleteSubscriptionHandler)))
		r.Method("POST", "/subscriptions/update", app.RateLimitMiddleware(http.HandlerFunc(app.UpdateSubscriptionHandler)))
		r.Handle("/assets", app.RateLimitMiddleware(http.HandlerFunc(app.AssetsHandler)))
		r.Method("POST", "/assets", app.RateLimitMiddleware(http.HandlerFunc(app.AssetsHandler)))
		r.Method("POST", "/assets/delete", app.RateLimitMiddleware(http.HandlerFunc(app.DeleteAssetHandler)))
		r.Method("GET", "/export", app.RateLimitMiddleware(http.HandlerFunc(app.ExportCVEsHandler)))
		r.Handle("/activity", app.RateLimitMiddleware(http.HandlerFunc(app.ActivityLogHandler)))
		r.Method("GET", "/activity/export", app.RateLimitMiddleware(http.HandlerFunc(app.ExportActivityLogHandler)))
		r.Handle(activityStreamPath, app.RateLimitMiddleware(http.HandlerFunc(app.ActivityStreamHandler)))
		r.Handle("/alerts", app.RateLimitMiddleware(http.HandlerFunc(app.AlertHistoryHandler)))
		r.Handle("/settings", app.RateLimitMiddleware(http.HandlerFunc(app.SettingsHandler)))
		r.Method("POST", "/settings/totp/generate", app.RateLimitMiddleware(http.HandlerFunc(app.GenerateTOTPHandler)))
		r.Method("POST", "/settings/totp/verify", app.RateLimitMiddleware(http.HandlerFunc(app.VerifyTOTPHandler)))
		r.Method("POST", "/settings/feed", app.RateLimitMiddleware(http.HandlerFunc(app.RegenerateFeedTokenHandler)))
		r.Method("POST", "/settings/password", app.RateLimitMiddleware(http.HandlerFunc(app.ChangePasswordHandler)))
		r.Method("POST", "/settings/email", app.RateLimitMiddleware(http.HandlerFunc(app.ChangeEmailHandler)))
		r.Method("POST", "/settings/delete", app.RateLimitMiddleware(http.HandlerFunc(app.DeleteAccountHandler)))
		r.Method("POST", "/api/onboarding/complete", app.RateLimitMiddleware(http.HandlerFunc(app.CompleteOnboardingHandler)))

		// Team routes
		r.Handle("/teams", app.RateLimitMiddleware(http.HandlerFunc(app.TeamsHandler)))
		r.Method("GET", "/teams/create", app.RateLimitMiddleware(http.HandlerFunc(app.CreateTeamHandler)))
		r.Method("POST", "/teams/create", app.RateLimitMiddleware(http.HandlerFunc(app.CreateTeamHandler)))
		r.Method("GET", "/teams/join", app.RateLimitMiddleware(http.HandlerFunc(app.JoinTeamHandler)))
		r.Method("POST", "/teams/join", app.RateLimitMiddleware(http.HandlerFunc(app.JoinTeamHandler)))
		r.Method("POST", "/teams/leave", app.RateLimitMiddleware(http.HandlerFunc(app.LeaveTeamHandler)))
		r.Method("POST", "/teams/invite/rotate", app.RateLimitMiddleware(http.HandlerFunc(app.RotateInviteHandler)))
		r.Method("POST", "/teams/members/remove", app.RateLimitMiddleware(http.HandlerFunc(app.RemoveTeamMemberHandler)))
		r.Method("POST", "/teams/switch", app.RateLimitMiddleware(http.HandlerFunc(app.SwitchTeamHandler)))

		// Admin routes
		r.Group(func(r chi.Router) {
			r.Use(app.AdminMiddleware)
			r.Handle("/admin/users", app.RateLimitMiddleware(http.HandlerFunc(app.AdminUserManagementHandler)))
			r.Method("POST", "/admin/users/delete", app.RateLimitMiddleware(http.HandlerFunc(app.AdminDeleteUserHandler)))
		})
	})

	// Static files
	r.Get("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		http.ServeFile(w, r, "./static/favicon.png")
	})
	r.Handle("/static/*", http.StripPrefix("/static/", staticFileHandler(http.Dir("./static/"))))

	csrfKey := cfg.CSRFKey
	if csrfKey == "" || len(csrfKey) != 32 {
		return nil, fmt.Errorf("cfg.CSRFKey is required and must be exactly 32 bytes")
	}

	csrfMiddleware := csrf.Protect(
		[]byte(csrfKey),
		csrf.Secure(cfg.SecureCookie),
		csrf.HttpOnly(true),
		csrf.SameSite(csrf.SameSiteLaxMode),
		csrf.Path("/"),
		csrf.FieldName("gorilla.csrf.Token"),
		csrf.RequestHeader("X-CSRF-Token"),
	)

	// Bypass CSRF checks for browser CSP report endpoint
	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/api/csp-report" {
			if req.Method != http.MethodPost {
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			contentType := req.Header.Get("Content-Type")
			if !strings.Contains(contentType, "application/csp-report") && !strings.Contains(contentType, "application/json") {
				http.Error(w, "Unsupported Media Type", http.StatusUnsupportedMediaType)
				return
			}
			r.ServeHTTP(w, req)
			return
		}
		csrfMiddleware(r).ServeHTTP(w, req)
	})

	// Configure strict CORS policies (Item 7)
	var allowedOrigins []string
	allowedOriginsStr := os.Getenv("ALLOWED_ORIGINS")
	if allowedOriginsStr != "" {
		for _, s := range strings.Split(allowedOriginsStr, ",") {
			allowedOrigins = append(allowedOrigins, strings.TrimSpace(s))
		}
	} else {
		allowedOrigins = []string{"http://localhost:8080", "http://127.0.0.1:8080"}
		baseURL := os.Getenv("BASE_URL")
		if baseURL != "" {
			allowedOrigins = append(allowedOrigins, strings.TrimSpace(baseURL))
		}
	}

	corsMiddleware := cors.New(cors.Options{
		AllowedOrigins:   allowedOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Content-Type", "Authorization", "X-CSRF-Token"},
		AllowCredentials: true,
		Debug:            os.Getenv("APP_ENV") == "development",
	})
	handler = corsMiddleware.Handler(handler)

	if cfg.SentryDSN != "" {
		sentryHandler := sentryhttp.New(sentryhttp.Options{
			Repanic: true,
		})
		handler = sentryHandler.Handle(handler)
	}

	return handler, nil
}

// staticFileHandler wraps http.FileServer to block directory listing and add cache headers.
func staticFileHandler(root http.FileSystem) http.Handler {
	fs := http.FileServer(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Block directory listings by checking if path ends with "/"
		if strings.HasSuffix(r.URL.Path, "/") || r.URL.Path == "" {
			http.NotFound(w, r)
			return
		}
		f, err := root.Open(r.URL.Path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		stat, err := f.Stat()
		_ = f.Close()
		if err != nil || stat.IsDir() {
			http.NotFound(w, r)
			return
		}

		if r.URL.Path == "/favicon.ico" || r.URL.Path == "/favicon.png" {
			w.Header().Set("Cache-Control", "public, max-age=86400")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		fs.ServeHTTP(w, r)
	})
}
