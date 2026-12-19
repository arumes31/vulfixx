package security

import "testing"

func TestParseWebhookURL(t *testing.T) {
	for _, raw := range []string{
		"http://hooks.example.invalid/path",
		"https://name@example.invalid/path",
		"https://hooks.example.invalid/path#fragment",
		"/relative",
	} {
		if _, err := ParseWebhookURL(raw); err == nil {
			t.Errorf("accepted an invalid webhook URL")
		}
	}
	if _, err := ParseWebhookURL("https://hooks.example.invalid:8443/path?token=fixture"); err != nil {
		t.Errorf("rejected a valid HTTPS webhook URL: %v", err)
	}
}
