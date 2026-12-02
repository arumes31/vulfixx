package worker

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/hibiken/asynq"
)

func TestIsEmailDomainBlacklisted(t *testing.T) {
	tests := []struct {
		email    string
		expected bool
	}{
		{"test@gmail.com", false},
		{"user@vulfixx.org", false},
		{"bad@mailinator.com", true},
		{"malicious@trashmail.com", true},
		{"attacker@sub.10minutemail.com", true},
		{"invalid-email", true},
		{"", true},
	}

	for _, tt := range tests {
		t.Run(tt.email, func(t *testing.T) {
			res := isEmailDomainBlacklisted(tt.email)
			if res != tt.expected {
				t.Errorf("expected isEmailDomainBlacklisted(%q) to be %v, got %v", tt.email, tt.expected, res)
			}
		})
	}
}

func TestIsEmailDomainBlacklisted_CustomEnv(t *testing.T) {
	t.Setenv("EMAIL_DOMAIN_BLACKLIST", "malicious.com,evil.org")

	tests := []struct {
		email    string
		expected bool
	}{
		{"test@gmail.com", false},
		{"attacker@malicious.com", true},
		{"user@evil.org", true},
		{"sub@evil.org", true},
		{"bad@mailinator.com", false}, // Overridden by env
	}

	for _, tt := range tests {
		t.Run(tt.email, func(t *testing.T) {
			res := isEmailDomainBlacklisted(tt.email)
			if res != tt.expected {
				t.Errorf("expected isEmailDomainBlacklisted(%q) to be %v, got %v", tt.email, tt.expected, res)
			}
		})
	}
}

func TestEmailTaskHandlers_BlacklistBlocking(t *testing.T) {
	mockMailer := &EmailSenderMockBlacklist{}
	w := &Worker{Mailer: mockMailer}

	payload1, err := json.Marshal(map[string]string{"email": "spam@mailinator.com", "token": "tok123"})
	if err != nil {
		t.Fatalf("failed to marshal payload1: %v", err)
	}
	if err := w.handleEmailVerificationTask(context.Background(), asynq.NewTask("task:email_verification", payload1)); err != nil {
		t.Errorf("blocked verification email should not be retried, got %v", err)
	}
	if mockMailer.Count > 0 {
		t.Errorf("expected no verification emails to be sent, but sent %d", mockMailer.Count)
	}

	payload2, err := json.Marshal(map[string]string{
		"old_email": "spam@mailinator.com",
		"old_token": "tok_old",
		"new_email": "spam@mailinator.com",
		"new_token": "tok_new",
	})
	if err != nil {
		t.Fatalf("failed to marshal payload2: %v", err)
	}
	if err := w.handleEmailChangeTask(context.Background(), asynq.NewTask("task:email_change", payload2)); err != nil {
		t.Errorf("blocked email change should not be retried, got %v", err)
	}
	if mockMailer.Count > 0 {
		t.Errorf("expected no email change notification emails to be sent, but sent %d", mockMailer.Count)
	}
}

type EmailSenderMockBlacklist struct {
	Count int
	Err   error
}

func (m *EmailSenderMockBlacklist) SendEmail(to, subject, body string) error {
	if m.Err != nil {
		return m.Err
	}
	m.Count++
	return nil
}
