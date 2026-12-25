package worker

import (
	"context"
	"cve-tracker/internal/models"
	"cve-tracker/internal/security"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pashagolub/pgxmock/v6"
)

func TestNotifier_Security(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var primary, redirected atomic.Int32
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/destination" {
					redirected.Add(1)
					w.WriteHeader(http.StatusOK)
					return
				}
				primary.Add(1)
				http.Redirect(w, r, "/destination", status)
			}))
			defer ts.Close()
			w := &Worker{webhookTransport: ts.Client().Transport, WebhookSecret: "test_secret"}
			cve := &models.CVE{CVEID: "CVE-2024-TEST", Description: "Test", CVSSScore: 5.0}
			success, msg := w.sendGenericWebhook(context.Background(), 7, ts.URL, cve, "Asset", "test@example.com")
			if success || !strings.HasPrefix(msg, "redirect blocked") || primary.Load() != 1 || redirected.Load() != 0 {
				t.Fatalf("redirect delivery = success %v, message %q, first %d, redirected %d", success, msg, primary.Load(), redirected.Load())
			}
		})
	}
}

func TestNotifier_RequestErrorsDoNotLeakWebhookURL(t *testing.T) {
	t.Setenv("TEST_MODE", "0")
	w := &Worker{WebhookSecret: "test_secret"}
	cve := &models.CVE{CVEID: "CVE-2024-TEST"}
	// Non-standard port is refused by the dialer, producing a *url.Error that embeds the URL.
	secretURL := "https://hooks.example.com:8443/services/T000/B000/SUPERSECRET"

	_, slackErr := w.postJSON(context.Background(), secretURL, map[string]string{"text": "x"})
	_, hookErr := w.sendGenericWebhook(context.Background(), 7, secretURL, cve, "", "")
	for _, msg := range []string{slackErr, hookErr} {
		if msg == "" {
			t.Fatal("expected an error message")
		}
		if strings.Contains(msg, "SUPERSECRET") || strings.Contains(msg, "/services/") {
			t.Errorf("error message leaks the webhook URL: %q", msg)
		}
		if !strings.Contains(msg, "hooks.example.com") {
			t.Errorf("error message should keep the host for debugging: %q", msg)
		}
	}
}

func TestDecryptWebhookURL_PlaintextFallback(t *testing.T) {
	t.Setenv("SESSION_KEY", "0123456789abcdef0123456789abcdef")
	plain := "https://hooks.slack.com/services/T/B/X"
	t.Setenv("ENCRYPTION_KEY", "test-encryption-key")
	// Written by the legacy SESSION_KEY scheme (models.EncryptWebhook, now test-only) for this key and URL.
	enc := "2RCI8whc_BpMaw8fLdBUMKhhUqB0n5LuCUVvX7Kl0l5z-Ubh19l5siOqiPSlg5KZT1jrYW0elR8m65yqjGxol3Fm"
	sealed := security.SealSecret(plain)
	// Plaintext fails DecryptWebhook (':' is not base64url), confirming the need for a fallback.
	if _, err := models.DecryptWebhook(plain); err == nil {
		t.Fatal("expected DecryptWebhook to reject a plaintext URL")
	}
	cases := map[string]string{enc: plain, sealed: plain, plain: plain, "": "", "garbage!!": ""}
	for in, want := range cases {
		if got := decryptWebhookURL(in); got != want {
			t.Errorf("decryptWebhookURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// A malformed Location header is quoted in the client error; the stored message
// must keep only the class and host.
func TestNotifier_MalformedRedirectDoesNotLeakLocation(t *testing.T) {
	t.Setenv("TEST_MODE", "1")
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://hooks.example.com/%zz/SUPERSECRET")
		w.WriteHeader(http.StatusFound)
	}))
	defer ts.Close()

	_, msg := (&Worker{webhookTransport: ts.Client().Transport}).postJSON(context.Background(), ts.URL+"/hook", map[string]string{"text": "x"})
	if strings.Contains(msg, "SUPERSECRET") || strings.Contains(msg, "%zz") {
		t.Errorf("error message leaks the Location header: %q", msg)
	}
	if !strings.HasPrefix(msg, "redirect blocked or invalid") {
		t.Errorf("message = %q, want the redirect class", msg)
	}
}

func TestResealLegacyWebhooks(t *testing.T) {
	t.Setenv("SESSION_KEY", "0123456789abcdef0123456789abcdef") // gitleaks:allow test fixture key
	t.Setenv("ENCRYPTION_KEY", "test-encryption-key")
	legacy := "2RCI8whc_BpMaw8fLdBUMKhhUqB0n5LuCUVvX7Kl0l5z-Ubh19l5siOqiPSlg5KZT1jrYW0elR8m65yqjGxol3Fm"
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatal(err)
	}
	defer mock.Close()
	mock.ExpectQuery("SELECT id, COALESCE\\(webhook_url").WillReturnRows(pgxmock.NewRows([]string{"id", "w", "s", "t"}).
		AddRow(1, "", legacy, "").      // legacy Slack URL: re-sealed
		AddRow(2, "garbage!!", "", "")) // cannot be opened: left alone
	mock.ExpectExec("UPDATE user_subscriptions SET").
		WithArgs("", sealedArg{}, "", 1, "", legacy, "").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	w := &Worker{Pool: mock}
	w.resealLegacyWebhooks(context.Background())
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatal(err)
	}
}

// sealedArg matches a value written by security.SealSecret.
type sealedArg struct{}

func (sealedArg) Match(v interface{}) bool {
	s, ok := v.(string)
	return ok && security.IsSealed(s) && security.OpenSecret(s) == "https://hooks.slack.com/services/T/B/X"
}
