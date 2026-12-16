package worker

import (
	"context"
	"cve-tracker/internal/models"
	"cve-tracker/internal/security"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pashagolub/pgxmock/v5"
)

func TestNotifier_Security(t *testing.T) {
	t.Setenv("TEST_MODE", "1") // Allow localhost for initial request
	t.Setenv("WEBHOOK_SECRET", "test_secret")

	var leakedSignature string
	var leakedHost string
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leakedSignature = r.Header.Get("X-Vulfixx-Signature")
		leakedHost = r.Host
		w.WriteHeader(http.StatusOK)
	}))
	defer targetServer.Close()

	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer redirectServer.Close()

	w := &Worker{WebhookSecret: "test_secret"}
	cve := &models.CVE{CVEID: "CVE-2024-TEST", Description: "Test", CVSSScore: 5.0}

	t.Run("DoesNotLeakSignatureOnRedirect", func(t *testing.T) {
		success, _ := w.sendGenericWebhook(context.Background(), redirectServer.URL, cve, "Asset", "test@example.com")
		if !success {
			t.Fatalf("Request failed")
		}
		if leakedSignature != "" {
			t.Errorf("X-Vulfixx-Signature leaked to different host: %s", leakedSignature)
		}
	})

	t.Run("DoesNotLeakHostHeaderOnRedirect", func(t *testing.T) {
		success, _ := w.sendGenericWebhook(context.Background(), redirectServer.URL, cve, "Asset", "test@example.com")
		if !success {
			t.Fatalf("Request failed")
		}
		if leakedHost != targetServer.Listener.Addr().String() {
			t.Errorf("Host header leaked or incorrect: got %s, want %s", leakedHost, targetServer.Listener.Addr().String())
		}
	})

	t.Run("BlocksRedirectToPrivateIP", func(t *testing.T) {
		var targetReached bool
		tsInner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetReached = true
			w.WriteHeader(http.StatusOK)
		}))
		defer tsInner.Close()

		rsInner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Setenv("TEST_MODE", "0") // Block next hop
			http.Redirect(w, r, tsInner.URL, http.StatusFound)
		}))
		defer rsInner.Close()

		success, err := w.sendGenericWebhook(context.Background(), rsInner.URL, cve, "Asset", "test@example.com")
		if success {
			t.Errorf("Expected failure on second hop redirect to private IP, but succeeded")
		} else {
			t.Logf("Correctly blocked during redirect: %s", err)
		}
		if targetReached {
			t.Errorf("Target server should not have been reached")
		}
	})

	t.Run("BlocksInvalidRedirectSchemes", func(t *testing.T) {
		rsInner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "ftp://example.com", http.StatusFound)
		}))
		defer rsInner.Close()

		success, err := w.sendGenericWebhook(context.Background(), rsInner.URL, cve, "Asset", "test@example.com")
		if success {
			t.Errorf("Expected failure on invalid scheme redirect, but succeeded")
		} else {
			t.Logf("Correctly blocked invalid scheme: %s", err)
		}
	})
}

func TestNotifier_RequestErrorsDoNotLeakWebhookURL(t *testing.T) {
	t.Setenv("TEST_MODE", "0")
	w := &Worker{WebhookSecret: "test_secret"}
	cve := &models.CVE{CVEID: "CVE-2024-TEST"}
	// Non-standard port is refused by the dialer, producing a *url.Error that embeds the URL.
	secretURL := "https://hooks.example.com:8443/services/T000/B000/SUPERSECRET"

	_, slackErr := w.postJSON(context.Background(), secretURL, map[string]string{"text": "x"})
	_, hookErr := w.sendGenericWebhook(context.Background(), secretURL, cve, "", "")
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
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://hooks.example.com/%zz/SUPERSECRET")
		w.WriteHeader(http.StatusFound)
	}))
	defer ts.Close()

	_, msg := (&Worker{}).postJSON(context.Background(), ts.URL+"/hook", map[string]string{"text": "x"})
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
		AddRow(1, "", legacy, "").           // legacy Slack URL: re-sealed
		AddRow(2, "garbage!!", "", ""))      // cannot be opened: left alone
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
