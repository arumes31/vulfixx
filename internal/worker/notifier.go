package worker

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"cve-tracker/internal/auth"
	"cve-tracker/internal/config"
	"cve-tracker/internal/models"
	"cve-tracker/internal/security"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// sendAlert delivers an alert on every enabled channel. It reports success when
// at least one channel delivered, or when no channel is deliverable (retrying
// would never change that).
func (w *Worker) sendAlert(ctx context.Context, sub models.UserSubscription, cve *models.CVE, email, assetName string) bool {
	failed, err := w.deliverAlert(ctx, sub, cve, email, assetName)
	if err != nil {
		return false
	}
	return len(failed) == 0 || len(failed) < len(alertChannels(sub))
}

// alertChannels lists the channels sendAlert attempts for a subscription.
func alertChannels(sub models.UserSubscription) []string {
	var chans []string
	if sub.EnableEmail {
		chans = append(chans, "email")
	}
	if sub.EnableWebhook && sub.WebhookURL != "" {
		chans = append(chans, "webhook")
	}
	if sub.EnableSlack && sub.SlackWebhookURL != "" {
		chans = append(chans, "slack")
	}
	if sub.EnableTeams && sub.TeamsWebhookURL != "" {
		chans = append(chans, "teams")
	}
	return chans
}

// deliverAlert sends the alert on every enabled channel and returns the
// channels that failed; an error means nothing was sent (every channel failed).
func (w *Worker) deliverAlert(ctx context.Context, sub models.UserSubscription, cve *models.CVE, email, assetName string) ([]string, error) {
	redacted := security.MaskEmail(email)
	slog.Info("ALERT: Processing multi-channel alert", "email", redacted, "cve_id", cve.CVEID)

	sev, color := getSeverityInfo(cve.CVSSScore)
	channels := alertChannels(sub)
	var acknowledgeToken, muteToken string
	if slices.Contains(channels, "email") || slices.Contains(channels, "slack") || slices.Contains(channels, "teams") {
		data := models.AlertAction{UserID: sub.UserID, CVEID: cve.ID, Keyword: sub.Keyword, SubscriptionID: sub.ID}
		var err error
		acknowledgeToken, err = w.issueAlertAction(ctx, models.AlertAcknowledge, data, 48*time.Hour)
		if err != nil {
			slog.Error("ALERT: Failed to create acknowledge link", "cve_id", cve.CVEID, "error", err)
			return channels, err
		}
		if sub.EnableEmail && sub.ID > 0 {
			muteToken, err = w.issueAlertAction(ctx, models.AlertMute, data, 24*time.Hour)
			if err != nil {
				// The optional mute link must not prevent delivery of the alert.
				slog.Warn("ALERT: Failed to create mute link", "cve_id", cve.CVEID, "error", err)
			}
		}
	}

	baseURL := config.AppConfig.BaseURL

	type result struct {
		channel string
		ok      bool
	}
	var wg sync.WaitGroup
	results := make(chan result, 4)
	run := func(channel string, send func() (bool, string)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, errMsg := send()
			w.logDelivery(sub.UserID, sub.ID, cve.ID, channel, ok, errMsg)
			results <- result{channel, ok}
		}()
	}

	for _, channel := range channels {
		switch channel {
		case "email":
			run(channel, func() (bool, string) {
				// Asset alerts have no subscription to mute.
				return w.sendEmailAlert(email, cve, sev, color, acknowledgeToken, muteToken, baseURL), ""
			})
		case "webhook":
			run(channel, func() (bool, string) {
				return w.sendGenericWebhook(ctx, sub.UserID, sub.WebhookURL, cve, assetName, email)
			})
		case "slack":
			run(channel, func() (bool, string) {
				return w.sendSlackAlert(ctx, sub.SlackWebhookURL, cve, assetName, color, acknowledgeToken, baseURL)
			})
		case "teams":
			run(channel, func() (bool, string) {
				return w.sendTeamsAlert(ctx, sub.TeamsWebhookURL, cve, assetName, color, acknowledgeToken, baseURL)
			})
		}
	}

	// Browser Push: not implemented, so it is logged as failed and not counted
	// as a delivery either way.
	if sub.EnableBrowserPush {
		w.logDelivery(sub.UserID, sub.ID, cve.ID, "browser", w.sendBrowserPush(sub.UserID, cve), "browser push not implemented")
	}

	wg.Wait()
	close(results)

	var failed []string
	for r := range results {
		if !r.ok {
			failed = append(failed, r.channel)
		}
	}
	return failed, nil
}

func (w *Worker) issueAlertAction(ctx context.Context, action string, data models.AlertAction, ttl time.Duration) (string, error) {
	token, err := auth.GenerateToken()
	if err != nil {
		return "", errors.New("generate alert action token")
	}
	value, err := json.Marshal(data)
	if err != nil {
		return "", errors.New("encode alert action")
	}
	if err := w.Redis.Set(ctx, models.AlertActionKey(action, token), value, ttl).Err(); err != nil {
		return "", errors.New("store alert action")
	}
	return token, nil
}

func (w *Worker) logDelivery(userID, subID, cveID int, channel string, success bool, errMsg string) {
	status := "success"
	if !success {
		status = "failure"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := w.Pool.Exec(ctx, `
		INSERT INTO notification_delivery_logs (user_id, subscription_id, cve_id, channel, status, error_message)
		VALUES ($1, NULLIF($2, 0), NULLIF($3, 0), $4, $5, $6)
	`, userID, subID, cveID, channel, status, errMsg)
	if err != nil {
		slog.Error("Failed to log notification delivery", "error", err)
	}
}

func getSeverityInfo(score float64) (string, string) {
	if score >= 9.0 {
		return "Critical", "#ff4d4d"
	}
	if score >= 7.0 {
		return "High", "#ff8c00"
	}
	if score >= 4.0 {
		return "Medium", "#ffcc00"
	}
	return "Low", "#00cc66"
}

// chatEscaper neutralises Slack mrkdwn control characters (<!channel>, <url|label>)
// and Teams markdown links in feed-supplied text: CVE descriptions are written by
// third parties and must not ping channels or disguise links inside an alert.
var chatEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "[", "(", "]", ")")

// chatTextLimit leaves room for the severity/asset prefix inside Slack's
// 3000-character section limit.
const chatTextLimit = 2500

// chatText escapes s and bounds the escaped result, never cutting an escape in half.
func chatText(s string) string {
	var b strings.Builder
	for _, r := range s {
		piece := chatEscaper.Replace(string(r))
		if b.Len()+len(piece) > chatTextLimit {
			break
		}
		b.WriteString(piece)
	}
	return b.String()
}

func (w *Worker) sendSlackAlert(ctx context.Context, webhookURL string, cve *models.CVE, asset string, color, token, baseURL string) (bool, string) {
	_ = color // For future use in Slack attachments
	desc := chatText(cve.Description)
	payload := map[string]interface{}{
		"blocks": []interface{}{
			map[string]interface{}{
				"type": "header",
				"text": map[string]interface{}{
					"type": "plain_text",
					"text": fmt.Sprintf("🚨 Security Alert: %s", cve.CVEID),
				},
			},
			map[string]interface{}{
				"type": "section",
				"text": map[string]interface{}{
					"type": "mrkdwn",
					"text": fmt.Sprintf("*Severity:* %.1f\n*Asset:* %s\n\n%s", cve.CVSSScore, chatEscaper.Replace(truncateRunes(asset, 80)), desc),
				},
			},
			map[string]interface{}{
				"type": "actions",
				"elements": []interface{}{
					map[string]interface{}{
						"type":  "button",
						"text":  map[string]interface{}{"type": "plain_text", "text": "Acknowledge"},
						"url":   fmt.Sprintf("%s/alert-action?action=acknowledge&token=%s", baseURL, token),
						"style": "primary",
					},
					map[string]interface{}{
						"type": "button",
						"text": map[string]interface{}{"type": "plain_text", "text": "View Detail"},
						"url":  fmt.Sprintf("%s/cve/%s", baseURL, cve.CVEID),
					},
				},
			},
		},
	}
	return w.postJSON(ctx, webhookURL, payload)
}

func (w *Worker) sendTeamsAlert(ctx context.Context, webhookURL string, cve *models.CVE, asset string, color, token, baseURL string) (bool, string) {
	_ = asset
	_ = color
	desc := chatText(cve.Description)
	payload := map[string]interface{}{
		"type": "message",
		"attachments": []interface{}{
			map[string]interface{}{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content": map[string]interface{}{
					"type": "AdaptiveCard",
					"body": []interface{}{
						map[string]interface{}{"type": "TextBlock", "text": "Security Alert: " + cve.CVEID, "weight": "bolder", "size": "medium"},
						map[string]interface{}{"type": "TextBlock", "text": desc, "wrap": true},
					},
					"actions": []interface{}{
						map[string]interface{}{
							"type":  "Action.OpenUrl",
							"title": "Acknowledge",
							"url":   fmt.Sprintf("%s/alert-action?action=acknowledge&token=%s", baseURL, token),
						},
					},
					"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
					"version": "1.0",
				},
			},
		},
	}
	return w.postJSON(ctx, webhookURL, payload)
}

func (w *Worker) sendBrowserPush(userID int, cve *models.CVE) bool {
	// Not implemented (would need web-push and VAPID keys), so never report success.
	slog.Info("Browser Push not implemented, skipping", "user_id", userID, "cve_id", cve.CVEID)
	return false
}

func (w *Worker) postJSON(ctx context.Context, webhookURL string, payload interface{}) (bool, string) {
	if _, err := security.ParseWebhookURL(webhookURL); err != nil {
		return false, err.Error()
	}

	data, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Sprintf("failed to marshal payload: %v", err)
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	client := w.webhookClient(10 * time.Second)

	req, err := http.NewRequestWithContext(ctx, "POST", webhookURL, strings.NewReader(string(data)))
	if err != nil {
		return false, "failed to create webhook request"
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return false, redactRequestError(err)
	}
	if resp != nil && resp.Body != nil {
		defer resp.Body.Close()
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, ""
	}
	return false, fmt.Sprintf("status %d", resp.StatusCode)
}

func (w *Worker) sendEmailAlert(email string, cve *models.CVE, sev, color, acknowledgeToken, muteToken, baseURL string) bool {
	advisories := classifyVendorAdvisories(cve.References)
	validAdvisories := slices.DeleteFunc(slices.Clone(advisories), func(adv string) bool {
		u, err := url.Parse(adv)
		return err != nil || (u.Scheme != "http" && u.Scheme != "https")
	})

	epssDisplay := "N/A"
	if cve.EPSSScore > 0 {
		epssDisplay = fmt.Sprintf("%.1f%%", cve.EPSSScore*100)
	}

	contentTmpl := `
		<div style="margin-bottom: 20px;">
			{{if .CISAKEV}}
			<div style="background: #ff4d4d; color: #ffffff; padding: 10px 15px; border-radius: 6px; margin-bottom: 25px; font-weight: bold; border-left: 5px solid #b30000;">⚠️ KNOWN EXPLOITED VULNERABILITY</div>
			{{end}}

			{{if .Advisories}}
			<div style='background: #1c2026; padding: 15px; border-radius: 8px; margin-bottom: 20px; border-left: 4px solid #ffcc00;'><strong style='opacity: 0.5;'>Vendor Advisories</strong><ul>
			{{range .Advisories}}
				<li><a href='{{.}}' style='color: #ffcc00;'>{{.}}</a></li>
			{{end}}
			</ul></div>
			{{end}}
		</div>
		<div style="background-color: #1c2026; padding: 20px; border-radius: 16px; border: 1px solid #232931; margin-bottom: 25px;">
			<div style="font-size: 14px; opacity: 0.7; margin-bottom: 10px; text-transform: uppercase; letter-spacing: 0.05em;">Vulnerability Metrics</div>
			<div style="font-size: 18px;">
				CVSS: <span style="color: {{.Color}}; font-weight: 800;">{{.CVSSScore}} ({{.Sev}})</span>
				<span style="color: #232931; margin: 0 10px;">|</span>
				EPSS: <span style="font-weight: 800; color: #ffffff;">{{.EPSSDisplay}}</span>
			</div>
		</div>
		<p style="font-size: 16px; line-height: 1.7; color: #dfe2eb; margin-bottom: 30px;">{{.Description}}</p>
		
		<div style="margin-top: 30px;">
			<table width="100%" border="0" cellspacing="0" cellpadding="0">
				<tr>
					<td width="{{if .CanMute}}48%{{else}}100%{{end}}">
						<a href="{{.BaseURL}}/alert-action?action=acknowledge&token={{.AcknowledgeToken}}" class="btn" style="display: block; text-align: center; padding: 14px 0; margin: 0;">ACKNOWLEDGE</a>
					</td>
					{{if .CanMute}}
					<td width="4%"></td>
					<td width="48%">
						<a href="{{.BaseURL}}/alert-action?action=mute&token={{.MuteToken}}" class="secondary-btn" style="display: block; text-align: center; padding: 14px 0; margin: 0;">MUTE KEYWORD</a>
					</td>
					{{end}}
				</tr>
			</table>
		</div>

		<div style="margin-top: 40px; text-align: center;">
			<a href="{{.BaseURL}}/dashboard" style="color: #00daf3; text-decoration: none; font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.1em;">Open Security Dashboard &rarr;</a>
		</div>
	`

	data := struct {
		CISAKEV          bool
		Advisories       []string
		Color            string
		CVSSScore        string
		Sev              string
		EPSSDisplay      string
		Description      string
		BaseURL          string
		AcknowledgeToken string
		MuteToken        string
		CanMute          bool
	}{
		CISAKEV:          cve.CISAKEV,
		Advisories:       validAdvisories,
		Color:            color,
		CVSSScore:        fmt.Sprintf("%.1f", cve.CVSSScore),
		Sev:              sev,
		EPSSDisplay:      epssDisplay,
		Description:      cve.Description,
		BaseURL:          baseURL,
		AcknowledgeToken: url.QueryEscape(acknowledgeToken),
		MuteToken:        url.QueryEscape(muteToken),
		CanMute:          muteToken != "",
	}

	body, err := RenderEmailTemplate("Security Alert: "+cve.CVEID, contentTmpl, data)
	if err != nil {
		slog.Error("Worker Notifier: Failed to render email template", "cve_id", cve.CVEID, "error", err)
		return false
	}

	err = w.Mailer.SendEmail(email, "Security Alert: "+cve.CVEID, body)
	return err == nil
}

func (w *Worker) sendGenericWebhook(ctx context.Context, userID int, webhookURL string, cve *models.CVE, asset, email string) (bool, string) {
	if _, err := security.ParseWebhookURL(webhookURL); err != nil {
		return false, err.Error()
	}

	payloadMap := map[string]interface{}{
		"cve_id":      cve.CVEID,
		"description": cve.Description,
		"cvss_score":  cve.CVSSScore,
		"asset_name":  asset,
	}
	if os.Getenv("WEBHOOK_INCLUDE_USER_EMAIL") == "true" {
		payloadMap["user_email"] = email
	}
	payload, _ := json.Marshal(payloadMap)

	const webhookTimeout = 10 * time.Second
	httpCtx, httpCancel := context.WithTimeout(ctx, webhookTimeout)
	defer httpCancel()

	client := w.webhookClient(webhookTimeout)

	req, err := http.NewRequestWithContext(httpCtx, "POST", webhookURL, strings.NewReader(string(payload)))
	if err != nil {
		return false, "failed to create webhook request"
	}
	req.Header.Set("Content-Type", "application/json")

	// Webhook Signing (Item 10)
	key := security.WebhookKey(w.WebhookSecret, userID)
	if key == "" {
		return false, "missing WebhookSecret"
	}
	timestamp := fmt.Sprintf("%d", time.Now().Unix())
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(timestamp + "." + string(payload)))
	signature := hex.EncodeToString(mac.Sum(nil))

	req.Header.Set("X-Vulfixx-Signature", signature)
	req.Header.Set("X-Vulfixx-Timestamp", timestamp)

	resp, err := client.Do(req)
	if err != nil {
		return false, redactRequestError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, ""
	}
	return false, fmt.Sprintf("status %d", resp.StatusCode)
}

// errRedirectBlocked marks redirects refused by the webhook client's CheckRedirect.
var errRedirectBlocked = errors.New("redirect blocked")

// redactRequestError describes a client.Do error by a fixed class and the host
// only: webhook URLs carry their secret in the path, the wrapped error can quote
// them (a Location header, for one), and the message is stored in delivery logs.
func redactRequestError(err error) string {
	host := ""
	var uerr *url.Error
	if errors.As(err, &uerr) {
		if u, perr := url.Parse(uerr.URL); perr == nil {
			host = u.Hostname()
		}
	}
	return fmt.Sprintf("%s (host %q)", classifyRequestError(err), host)
}

func classifyRequestError(err error) string {
	var netErr net.Error
	var dnsErr *net.DNSError
	var recordErr tls.RecordHeaderError
	var certErr *tls.CertificateVerificationError
	var authErr x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	switch {
	case errors.Is(err, errRedirectBlocked), strings.Contains(err.Error(), "Location header"):
		return "redirect blocked or invalid"
	case errors.As(err, &dnsErr):
		return "DNS failure"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.As(err, &recordErr), errors.As(err, &certErr), errors.As(err, &authErr),
		errors.As(err, &hostErr), errors.As(err, &invalidErr):
		return "TLS error"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	default:
		return "request failed"
	}
}

// decryptWebhookURL opens a stored webhook URL: sealed with ENCRYPTION_KEY (current),
// encrypted with the legacy SESSION_KEY scheme, or plaintext from before encryption.
func decryptWebhookURL(stored string) string {
	if security.IsSealed(stored) {
		return security.OpenSecret(stored)
	}
	plain, err := models.DecryptWebhook(stored)
	if err == nil {
		return plain
	}
	if strings.HasPrefix(stored, "http://") || strings.HasPrefix(stored, "https://") {
		return stored
	}
	// Typically a rotated SESSION_KEY: say so instead of silently dropping the channel.
	slog.Warn("Stored webhook URL cannot be decrypted; channel skipped until the monitor is saved again", "error", err)
	return ""
}

// allowedWebhookPorts is 443 plus any TLS ports listed in ALLOWED_WEB_PORTS.
func allowedWebhookPorts() map[string]bool {
	allowedPorts := map[string]bool{"443": true}
	if extraPorts := os.Getenv("ALLOWED_WEB_PORTS"); extraPorts != "" {
		for _, p := range strings.Split(extraPorts, ",") {
			allowedPorts[strings.TrimSpace(p)] = true
		}
		slog.Warn("Worker: [SECURITY] Non-default webhook ports are enabled via ALLOWED_WEB_PORTS. Ensure internal services are not exposed.", "allowed_ports", extraPorts)
	}
	return allowedPorts
}

func (w *Worker) webhookClient(timeout time.Duration) *http.Client {
	client := newSafeHTTPClient(timeout)
	if w.webhookTransport != nil {
		client.Transport = w.webhookTransport
	}
	return client
}

func newSafeHTTPClient(timeout time.Duration) *http.Client {
	allowedPorts := allowedWebhookPorts()

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		DisableKeepAlives: true, // Short-lived client for webhooks
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}

			// Port restriction: allow only standard web ports
			if !allowedPorts[portStr] {
				if os.Getenv("TEST_MODE") != "1" {
					return nil, fmt.Errorf("blocked non-standard port: %s", portStr)
				}
			}

			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}

			var safeIP net.IP
			for _, ipAddr := range ips {
				if security.IsIPSafe(ipAddr.IP) {
					safeIP = ipAddr.IP
					break
				}
			}

			if safeIP == nil {
				return nil, fmt.Errorf("no safe IP for %s", host)
			}

			return dialer.DialContext(ctx, network, net.JoinHostPort(safeIP.String(), portStr))
		},
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// A webhook is a credential-bearing, user-configured destination. A
		// redirect must not transfer its body or action link to any other URL.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirectBlocked
		},
	}
}

// resealLegacyWebhooks re-encrypts webhook URLs still stored with the legacy
// SESSION_KEY scheme (or in plaintext) with ENCRYPTION_KEY, so rotating
// SESSION_KEY no longer breaks them. Rows that cannot be opened are left alone.
func (w *Worker) resealLegacyWebhooks(ctx context.Context) {
	if os.Getenv("ENCRYPTION_KEY") == "" {
		return
	}
	rows, err := w.Pool.Query(ctx, `SELECT id, COALESCE(webhook_url, ''), COALESCE(slack_webhook_url, ''), COALESCE(teams_webhook_url, '')
		FROM user_subscriptions
		WHERE (webhook_url <> '' AND webhook_url NOT LIKE 'enc:v1:%')
		   OR (slack_webhook_url <> '' AND slack_webhook_url NOT LIKE 'enc:v1:%')
		   OR (teams_webhook_url <> '' AND teams_webhook_url NOT LIKE 'enc:v1:%')`)
	if err != nil {
		slog.Error("Worker: Failed to query legacy webhook URLs", "error", err)
		return
	}
	type row struct {
		id   int
		urls [3]string
	}
	var todo []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.urls[0], &r.urls[1], &r.urls[2]); err != nil {
			slog.Error("Worker: Failed to scan legacy webhook row", "error", err)
			continue
		}
		todo = append(todo, r)
	}
	rows.Close()

	for _, r := range todo {
		var sealed [3]string
		ok := true
		for i, stored := range r.urls {
			if stored == "" || security.IsSealed(stored) {
				sealed[i] = stored
				continue
			}
			plain := decryptWebhookURL(stored)
			if plain == "" {
				ok = false // undecryptable: keep the row as it is
				break
			}
			if sealed[i] = security.SealSecret(plain); sealed[i] == "" {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if _, err := w.Pool.Exec(ctx, `UPDATE user_subscriptions SET
			webhook_url = CASE WHEN $1 = '' THEN webhook_url ELSE $1 END,
			slack_webhook_url = CASE WHEN $2 = '' THEN slack_webhook_url ELSE $2 END,
			teams_webhook_url = CASE WHEN $3 = '' THEN teams_webhook_url ELSE $3 END
			WHERE id = $4
			  -- Skip a row a user edited since it was read; the next start re-seals it.
			  AND COALESCE(webhook_url, '') = $5 AND COALESCE(slack_webhook_url, '') = $6 AND COALESCE(teams_webhook_url, '') = $7`,
			sealed[0], sealed[1], sealed[2], r.id, r.urls[0], r.urls[1], r.urls[2]); err != nil {
			slog.Error("Worker: Failed to re-seal webhook URLs", "subscription_id", r.id, "error", err)
		}
	}
	if len(todo) > 0 {
		slog.Info("Worker: Re-sealed legacy webhook URLs", "count", len(todo))
	}
}
