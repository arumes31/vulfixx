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
