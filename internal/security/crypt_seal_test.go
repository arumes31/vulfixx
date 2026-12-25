package security

import "testing"

func TestSealSecret(t *testing.T) {
	t.Setenv("ENCRYPTION_KEY", "test-key")
	sealed := SealSecret("JBSWY3DPEHPK3PXP")
	if !IsSealed(sealed) {
		t.Fatalf("secret was stored unencrypted: %q", sealed)
	}
	if got := OpenSecret(sealed); got != "JBSWY3DPEHPK3PXP" {
		t.Errorf("round trip = %q", got)
	}
	if got := OpenSecret("LEGACYPLAINTEXT"); got != "LEGACYPLAINTEXT" {
		t.Errorf("legacy plaintext must pass through, got %q", got)
	}
	t.Setenv("ENCRYPTION_KEY", "other-key")
	if got := OpenSecret(sealed); got != "" {
		t.Errorf("wrong key must fail closed, got %q", got)
	}
	t.Setenv("ENCRYPTION_KEY", "")
	if got := SealSecret("x"); got != "x" {
		t.Errorf("without a key the value is stored as-is, got %q", got)
	}
}

func TestWebhookKey(t *testing.T) {
	key := WebhookKey("master", 1)
	if len(key) != 64 || key != WebhookKey("master", 1) {
		t.Errorf("key must be 64 hex characters and stable, got %q", key)
	}
	if key == WebhookKey("master", 2) || key == WebhookKey("other", 1) {
		t.Error("another user or another secret must give another key")
	}
	if WebhookKey("", 1) != "" {
		t.Error("without WEBHOOK_SECRET there is no key")
	}
}
