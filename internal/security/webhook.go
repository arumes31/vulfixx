package security

import (
	"errors"
	"net/url"
	"strings"
)

// ParseWebhookURL validates the transport policy at configuration and delivery.
// Endpoint paths and query strings can contain credentials; do not echo them in errors.
func ParseWebhookURL(raw string) (*url.URL, error) {
	if len(raw) > 2048 {
		return nil, errors.New("webhook URL is too long")
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.Contains(raw, "#") {
		return nil, errors.New("webhook URL must use HTTPS without user information or a fragment")
	}
	return u, nil
}
