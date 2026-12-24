package worker

import (
	"context"
	"cve-tracker/internal/models"
	"cve-tracker/internal/security"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWebhookSSRF_Vulnerabilities(t *testing.T) {
	t.Setenv("TEST_MODE", "0")
	t.Setenv("WEBHOOK_SECRET", "test_secret")

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	w := &Worker{HTTP: http.DefaultClient, WebhookSecret: "test_secret"}
	cve := &models.CVE{CVEID: "CVE-2024-TEST", Description: "Test", CVSSScore: 5.0}

	t.Run("BlocksNonStandardPort", func(t *testing.T) {
		success, err := w.sendGenericWebhook(context.Background(), ts.URL, cve, "Asset", "test@example.com")
		if success {
			t.Errorf("Expected non-standard port to be blocked, but it succeeded")
		} else {
			t.Logf("Correctly blocked non-standard port: %s", err)
		}
	})

	t.Run("BlocksPrivateIPOnStandardPort", func(t *testing.T) {
		// We use a loopback address on the standard HTTPS port
		success, err := w.sendGenericWebhook(context.Background(), "https://127.0.0.1:443", cve, "Asset", "test@example.com")
		if success {
			t.Errorf("Expected private IP to be blocked on port 80, but it succeeded")
		} else {
			t.Logf("Correctly blocked private IP: %s", err)
		}
	})
}

func TestAllowedWebhookPorts(t *testing.T) {
	t.Setenv("ALLOWED_WEB_PORTS", "8443")
	ports := allowedWebhookPorts()
	for port, want := range map[string]bool{"443": true, "8443": true, "80": false, "6379": false} {
		if ports[port] != want {
			t.Errorf("port %s allowed = %v, want %v", port, ports[port], want)
		}
	}
}

func TestWebhookSSRF_Redirects(t *testing.T) {
	t.Setenv("TEST_MODE", "1") // Allow loopback and non-standard ports
	t.Setenv("WEBHOOK_SECRET", "test_secret")

	var initialCalled, targetCalled atomic.Bool
	targetServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalled.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetServer.Close()

	redirectServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		initialCalled.Store(true)
		http.Redirect(w, r, targetServer.URL, http.StatusTemporaryRedirect)
	}))
	defer redirectServer.Close()

	w := &Worker{webhookTransport: redirectServer.Client().Transport, WebhookSecret: "test_secret"}
	cve := &models.CVE{CVEID: "CVE-2024-TEST", Description: "Test", CVSSScore: 5.0}

	success, err := w.sendGenericWebhook(context.Background(), redirectServer.URL, cve, "Asset", "test@example.com")

	if success || !initialCalled.Load() || !strings.Contains(err, "redirect blocked") {
		t.Errorf("redirect delivery = (%v, %q), want first delivery and a rejected redirect", success, err)
	}
	if targetCalled.Load() {
		t.Fatal("request reached the redirect destination")
	}
}

func TestIsSafeIP_Internal(t *testing.T) {
	tests := []struct {
		ip   string
		safe bool
	}{
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"192.168.1.1", false},
		{"172.16.0.1", false},
		{"169.254.169.254", false},
		{"::1", false},
	}

	for _, tc := range tests {
		ip := net.ParseIP(tc.ip)
		if security.IsIPSafe(ip) != tc.safe {
			t.Errorf("security.IsIPSafe(%s) = %v, want %v", tc.ip, !tc.safe, tc.safe)
		}
	}
}
