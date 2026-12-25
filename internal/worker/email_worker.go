package worker

import (
	"cve-tracker/internal/config"
	"fmt"
	"net/url"
	"os"
	"strings"
)

func (w *Worker) sendEmailChangeNotification(email, token, emailType string) error {
	subject := "Confirm Your Email Change"
	baseURL := config.AppConfig.BaseURL
	if baseURL == "" {
		baseURL = os.Getenv("BASE_URL")
	}
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}
	encodedToken := url.QueryEscape(token)
	link := fmt.Sprintf("%s/confirm-email-change?token=%s", baseURL, encodedToken)

	var contentTmpl string
	switch emailType {
	case "old":
		subject = "Security Alert: Email Change Requested"
		contentTmpl = `
			<p>A request was made to change the email address for your Vulfixx account. If you did not make this request, please secure your account immediately.</p>
			<div style="text-align: center; margin: 30px 0;">
				<a href="{{.Link}}" class="btn">Confirm Request</a>
			</div>
			<p style="font-size: 12px; opacity: 0.6; text-align: center;">Or copy this link: {{.Link}}</p>
		`
	case "new":
		subject = "Confirm Your New Email Address"
		contentTmpl = `
			<p>Please confirm your new email address to complete the transition for your Vulfixx account:</p>
			<div style="text-align: center; margin: 30px 0;">
				<a href="{{.Link}}" class="btn">Confirm Email</a>
			</div>
			<p style="font-size: 12px; opacity: 0.6; text-align: center;">Or copy this link: {{.Link}}</p>
		`
	default:
		contentTmpl = `
			<p>Please click the button below to confirm your email change for Vulfixx:</p>
			<div style="text-align: center; margin: 30px 0;">
				<a href="{{.Link}}" class="btn">Confirm Change</a>
			</div>
			<p style="font-size: 12px; opacity: 0.6; text-align: center;">Or copy this link: {{.Link}}</p>
		`
	}

	data := struct {
		Link string
	}{
		Link: link,
	}

	body, err := RenderEmailTemplate(subject, contentTmpl, data)
	if err != nil {
		return fmt.Errorf("failed to render email template: %w", err)
	}

	return w.Mailer.SendEmail(email, subject, body)
}

func (w *Worker) sendVerificationEmail(email, token string) error {
	subject := "Verify Your Email Address"
	baseURL := config.AppConfig.BaseURL
	if baseURL == "" {
		baseURL = os.Getenv("BASE_URL")
	}
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}
	encodedToken := url.QueryEscape(token)
	link := fmt.Sprintf("%s/verify-email?token=%s", baseURL, encodedToken)

	contentTmpl := `
		<p>Welcome to <strong>Vulfixx</strong>, your modern threat intelligence platform. Please verify your email address to activate your access profile. You will be asked for the password you registered with.</p>
		<div style="text-align: center; margin: 30px 0;">
			<a href="{{.Link}}" class="btn">Verify Account</a>
		</div>
		<p style="font-size: 12px; opacity: 0.6; text-align: center;">Or copy this link: {{.Link}}</p>
		<p style="font-size: 12px; opacity: 0.6; text-align: center;">If you didn't create this account, you can safely ignore this email.</p>
		`

	data := struct {
		Link string
	}{
		Link: link,
	}

	body, err := RenderEmailTemplate(subject, contentTmpl, data)
	if err != nil {
		return fmt.Errorf("failed to render verification email template: %w", err)
	}

	return w.Mailer.SendEmail(email, subject, body)
}

func isEmailDomainBlacklisted(email string) bool {
	parts := strings.Split(email, "@")
	if len(parts) != 2 {
		return true // Block invalid/empty email formats
	}
	domain := strings.ToLower(strings.TrimSpace(parts[1]))

	blacklistStr := os.Getenv("EMAIL_DOMAIN_BLACKLIST")
	var blacklist []string
	if blacklistStr != "" {
		blacklist = strings.Split(blacklistStr, ",")
	} else {
		// Common disposable email domains
		blacklist = []string{
			"mailinator.com", "trashmail.com", "guerrillamail.com", "10minutemail.com",
			"tempmail.com", "dispostable.com", "sharklasers.com", "getairmail.com",
		}
	}

	for _, blocked := range blacklist {
		blocked = strings.ToLower(strings.TrimSpace(blocked))
		if domain == blocked || strings.HasSuffix(domain, "."+blocked) {
			return true
		}
	}
	return false
}
