package config

import "testing"

func TestIsPlaceholder(t *testing.T) {
	for val, want := range map[string]bool{
		"change-me-to-a-long-random-string": true,
		"replace-with-a-random-32-byte-key": true,
		"YOUR_TOTP_SECRET_BASE32":           true,
		"q8Zr1v0cT4nYw2LkJ5mH7sXe":          false,
		"":                                  false,
	} {
		if got := isPlaceholder(val); got != want {
			t.Errorf("isPlaceholder(%q) = %v, want %v", val, got, want)
		}
	}
}
