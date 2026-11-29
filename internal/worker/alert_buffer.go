package worker

import (
	"context"
	"cve-tracker/internal/config"
	"cve-tracker/internal/models"
	"cve-tracker/internal/security"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5"
)

var (
	bufferTimeHigh     = 1 * time.Minute
	bufferTimeStandard = 5 * time.Minute
)

// flushAlertBufferTask delivers a user's buffered (digest) alerts.
const flushAlertBufferTask = "task:flush_alert_buffer"

// bufferedAlert is one entry of a user's alert_buffer list. Only the subscription
// id is stored, never the subscription itself, so decrypted webhook URLs are not
// written to Redis; the subscription is reloaded at flush time.
type bufferedAlert struct {
	CVE       models.CVE `json:"cve"`
	Email     string     `json:"email"`
	AssetName string     `json:"asset_name"`
	SubID     int        `json:"sub_id"`
	// Sub is only set on entries buffered before sub_id existed.
	Sub *models.UserSubscription `json:"sub,omitempty"`
}

func (w *Worker) bufferAlert(ctx context.Context, userID int, cve *models.CVE, sub models.UserSubscription, email, assetName string) bool {
	// Mode-Based Routing:
	if sub.AggregationMode == "instant" || sub.AggregationMode == "" || cve.CVSSScore >= 9.0 {
		return w.sendAlert(sub, cve, email, assetName)
	}

	key := fmt.Sprintf("alert_buffer:%d", userID)
	data := map[string]interface{}{
		"id":         fmt.Sprintf("%d_%d", time.Now().UnixNano(), userID), // Unique ID for safe LRem
		"cve":        cve,
		"email":      email,
		"asset_name": assetName,
		"sub_id":     sub.ID,
	}
	blob, err := json.Marshal(data)
	if err != nil {
		log.Printf("Error marshaling alert buffer data: %v", err)
		return false
	}
	if err := w.Redis.RPush(ctx, key, blob).Err(); err != nil {
		log.Printf("Error pushing to alert buffer: %v", err)
		return false
	}

	bufferTime := bufferTimeStandard
	if sub.AggregationMode == "hourly" {
		bufferTime = 1 * time.Hour
	} else if sub.AggregationMode == "daily" {
		bufferTime = 24 * time.Hour
	} else if cve.CVSSScore >= 7.0 {
		bufferTime = bufferTimeHigh
	}
	if err := w.scheduleBufferFlush(ctx, userID, sub.AggregationMode, bufferTime); err != nil {
		log.Printf("Error scheduling alert buffer flush for user %d: %v", userID, err)
		// Rollback the pushed alert
		if rErr := w.Redis.LRem(ctx, key, 1, blob).Err(); rErr != nil {
			log.Printf("Error rolling back pushed alert for %s: %v", key, rErr)
		}
		return false
	}
	return true
}

// scheduleBufferFlush makes sure a flush of the user's buffer runs at the end of
// the current window. With asynq the flush is a persisted task, so a restart does
// not lose it. The task id includes the window end: alerts in the same window
// share one task, and a running or archived task never blocks the next window.
func (w *Worker) scheduleBufferFlush(ctx context.Context, userID int, mode string, window time.Duration) error {
	if w.AsynqClient == nil {
		return w.scheduleBufferFlushLegacy(ctx, userID, window)
	}
	at := time.Now().Truncate(window).Add(window)
	payload, err := json.Marshal(map[string]int{"user_id": userID})
	if err != nil {
		return err
	}
	_, err = w.AsynqClient.EnqueueContext(ctx, asynq.NewTask(flushAlertBufferTask, payload),
		asynq.ProcessAt(at), asynq.TaskID(fmt.Sprintf("flush:%s:%d:%d", mode, userID, at.Unix())), asynq.MaxRetry(10))
	if errors.Is(err, asynq.ErrTaskIDConflict) {
		return nil // already scheduled for this window
	}
	return err
}

// scheduleBufferFlushLegacy is the in-process fallback used without an asynq
// client (tests, legacy Redis-queue mode); a restart loses the pending flush.
func (w *Worker) scheduleBufferFlushLegacy(ctx context.Context, userID int, bufferTime time.Duration) error {
	processingKey := fmt.Sprintf("alert_processing:%d", userID)
	// Lock TTL = buffer time + processing buffer
	set, err := w.Redis.SetNX(ctx, processingKey, "true", bufferTime+10*time.Minute).Result()
	if err != nil || !set {
		return err
	}
	/* #nosec G118 */
	go func(bTime time.Duration, pKey string, uid int) {
		bgCtx := context.Background()
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(bgCtx, 5*time.Second)
			defer cancel()
			w.Redis.Del(cleanupCtx, pKey)
		}()

		// Initial wait
		time.Sleep(bTime)

		for {
			if err := w.processUserBuffer(bgCtx, uid); err != nil {
				log.Printf("Error flushing alert buffer for user %d: %v", uid, err)
				break
			}

			// Re-check buffer length
			bufferKey := fmt.Sprintf("alert_buffer:%d", uid)
			llen, err := w.Redis.LLen(bgCtx, bufferKey).Result()
			if err != nil || llen == 0 {
				break
			}
			// Small backoff before reprocessing
			time.Sleep(1 * time.Second)
		}
	}(bufferTime, processingKey, userID)
	return nil
}

func (w *Worker) handleFlushAlertBufferTask(ctx context.Context, t *asynq.Task) error {
	var p struct {
		UserID int `json:"user_id"`
	}
	if err := json.Unmarshal(t.Payload(), &p); err != nil || p.UserID == 0 {
		return fmt.Errorf("invalid flush payload: %v: %w", err, asynq.SkipRetry)
	}
	return w.processUserBuffer(ctx, p.UserID)
}

// scheduleExistingBuffers schedules a flush for every buffer already in Redis, so
// entries left by a previous process are delivered after a restart or deploy.
// Old-format buffers (written by the in-memory timer, which a restart lost) are
// flushed within a minute; current ones already have a persisted flush task and
// only get a daily backstop, so a deploy does not send pending digests early.
// shortcut: SCAN only covers one node on Redis Cluster; extend if cluster mode is used for buffers.
func (w *Worker) scheduleExistingBuffers(ctx context.Context) {
	if w.Redis == nil || w.AsynqClient == nil {
		return
	}
	iter := w.Redis.Scan(ctx, 0, "alert_buffer:*", 100).Iterator()
	for iter.Next(ctx) {
		uid, err := strconv.Atoi(strings.TrimPrefix(iter.Val(), "alert_buffer:"))
		if err != nil {
			continue
		}
		window := 24 * time.Hour
		if head, _ := w.Redis.LIndex(ctx, iter.Val(), 0).Result(); strings.Contains(head, `"sub":{`) {
			window = bufferTimeHigh
		}
		if err := w.scheduleBufferFlush(ctx, uid, "recover", window); err != nil {
			slog.Error("Worker: failed to schedule flush for existing alert buffer", "user_id", uid, "error", err)
		}
	}
	if err := iter.Err(); err != nil {
		slog.Error("Worker: failed to scan existing alert buffers", "error", err)
	}
}

// loadAlertSubscription reloads a subscription with its webhook URLs decrypted.
func (w *Worker) loadAlertSubscription(ctx context.Context, userID, subID int) (*models.UserSubscription, error) {
	var s models.UserSubscription
	var webhookURL, slackURL, teamsURL string
	err := w.Pool.QueryRow(ctx, `
		SELECT id, user_id, COALESCE(keyword, ''), COALESCE(webhook_url, ''), COALESCE(slack_webhook_url, ''), COALESCE(teams_webhook_url, ''),
		       enable_email, enable_webhook, enable_slack, enable_teams, enable_browser_push
		FROM user_subscriptions WHERE id = $1 AND user_id = $2
	`, subID, userID).Scan(&s.ID, &s.UserID, &s.Keyword, &webhookURL, &slackURL, &teamsURL,
		&s.EnableEmail, &s.EnableWebhook, &s.EnableSlack, &s.EnableTeams, &s.EnableBrowserPush)
	if err != nil {
		return nil, err
	}
	s.WebhookURL = decryptWebhookURL(webhookURL)
	s.SlackWebhookURL = decryptWebhookURL(slackURL)
	s.TeamsWebhookURL = decryptWebhookURL(teamsURL)
	return &s, nil
}

// processUserBuffer takes the user's buffered alerts and delivers them. When
// every channel fails the alerts are pushed back and an error is returned, so a
// retry delivers them instead of the digest being lost.
func (w *Worker) processUserBuffer(ctx context.Context, userID int) error {
	key := fmt.Sprintf("alert_buffer:%d", userID)
	// Atomic: Fetch all and delete, so concurrent flushes never send twice.
	pipe := w.Redis.TxPipeline()
	lrange := pipe.LRange(ctx, key, 0, -1)
	pipe.Del(ctx, key)
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("take alert buffer for user %d: %w", userID, err)
	}
	blobs, err := lrange.Result()
	if err != nil {
		return fmt.Errorf("read alert buffer for user %d: %w", userID, err)
	}
	if len(blobs) == 0 {
		return nil
	}

	if err := w.deliverBufferedAlerts(ctx, userID, blobs); err != nil {
		vals := make([]interface{}, len(blobs))
		for i, b := range blobs {
			vals[i] = b
		}
		if pErr := w.Redis.RPush(ctx, key, vals...).Err(); pErr != nil {
			return fmt.Errorf("%w; re-buffering %d alerts failed: %v", err, len(blobs), pErr)
		}
		return err
	}
	return nil
}

type digestItem struct {
	alert bufferedAlert
	sub   *models.UserSubscription
}

func (w *Worker) deliverBufferedAlerts(ctx context.Context, userID int, blobs []string) error {
	subs := make(map[int]*models.UserSubscription)
	var items []digestItem
	for _, b := range blobs {
		var a bufferedAlert
		if err := json.Unmarshal([]byte(b), &a); err != nil {
			log.Printf("Error unmarshaling alert blob: %v", err)
			continue
		}
		subID := a.SubID
		if subID == 0 && a.Sub != nil {
			subID = a.Sub.ID
		}
		var sub *models.UserSubscription
		if subID == 0 {
			// Asset alerts have no subscription: email only.
			sub = &models.UserSubscription{UserID: userID, EnableEmail: true}
		} else if cached, ok := subs[subID]; ok {
			sub = cached
		} else {
			loaded, err := w.loadAlertSubscription(ctx, userID, subID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("load subscription %d: %w", subID, err)
			}
			sub = loaded // nil when the subscription was deleted: drop its alerts
			subs[subID] = sub
		}
		if sub != nil {
			items = append(items, digestItem{alert: a, sub: sub})
		}
	}
	if len(items) == 0 {
		return nil
	}

	if len(items) == 1 {
		it := items[0]
		if !w.sendAlert(*it.sub, &it.alert.CVE, it.alert.Email, it.alert.AssetName) {
			return fmt.Errorf("buffered alert delivery failed for user %d", userID)
		}
		return nil
	}

	baseURLStr := config.AppConfig.BaseURL
	if baseURLStr == "" {
		baseURLStr = os.Getenv("BASE_URL")
	}
	parsedBase, err := url.Parse(baseURLStr)
	if err != nil || (parsedBase.Scheme != "http" && parsedBase.Scheme != "https") {
		baseURLStr = "http://localhost:8080"
	} else {
		baseURLStr = parsedBase.String()
	}

	// Honour each subscription's channel flags.
	// shortcut: every channel lists all buffered CVEs, not only the ones from subscriptions using that channel.
	emails := make(map[string]bool)
	slackTargets := make(map[string]int) // url -> subscription id
	teamsTargets := make(map[string]int)
	for _, it := range items {
		if it.sub.EnableEmail && it.alert.Email != "" {
			emails[it.alert.Email] = true
		}
		if it.sub.EnableSlack && it.sub.SlackWebhookURL != "" {
			slackTargets[it.sub.SlackWebhookURL] = it.sub.ID
		}
		if it.sub.EnableTeams && it.sub.TeamsWebhookURL != "" {
			teamsTargets[it.sub.TeamsWebhookURL] = it.sub.ID
		}
	}

	attempted, succeeded := 0, 0
	record := func(ok bool) {
		attempted++
		if ok {
			succeeded++
		}
	}

	if len(emails) > 0 {
		body, err := renderDigestEmail(items, baseURLStr)
		if err != nil {
			return fmt.Errorf("render digest for user %d: %w", userID, err)
		}
		for email := range emails {
			if err := w.Mailer.SendEmail(email, "Threat Brief: Multiple Vulnerabilities Detected", body); err != nil {
				log.Printf("Failed to send threat brief to %s: %v", security.MaskEmail(email), err)
				w.logDelivery(userID, 0, 0, "email", false, err.Error())
				record(false)
			} else {
				w.logDelivery(userID, 0, 0, "email", true, "")
				record(true)
			}
		}
	}

	title := fmt.Sprintf("Intelligence Brief: %d New Threats Detected", len(items))
	if len(slackTargets) > 0 {
		msg := fmt.Sprintf("🛡️ *%s*\n\n", title)
		for _, it := range items {
			if it.alert.AssetName != "" {
				msg += fmt.Sprintf("• *%s* (CVSS: %.1f) - %s\n", it.alert.CVE.CVEID, it.alert.CVE.CVSSScore, it.alert.AssetName)
			} else {
				msg += fmt.Sprintf("• *%s* (CVSS: %.1f)\n", it.alert.CVE.CVEID, it.alert.CVE.CVSSScore)
			}
		}
		msg += fmt.Sprintf("\n<%s/dashboard|Analyze in Command Console>", baseURLStr)
		for target, subID := range slackTargets {
			ok, errMsg := w.postJSON(target, map[string]interface{}{"text": msg})
			w.logDelivery(userID, subID, 0, "slack", ok, errMsg)
			record(ok)
		}
	}

	if len(teamsTargets) > 0 {
		msg := title + "\n\n"
		for _, it := range items {
			msg += fmt.Sprintf("- %s (CVSS: %.1f)\n", it.alert.CVE.CVEID, it.alert.CVE.CVSSScore)
		}
		payload := map[string]interface{}{
			"type": "message",
			"attachments": []interface{}{map[string]interface{}{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content": map[string]interface{}{
					"type":    "AdaptiveCard",
					"body":    []interface{}{map[string]interface{}{"type": "TextBlock", "text": msg, "wrap": true}},
					"actions": []interface{}{map[string]interface{}{"type": "Action.OpenUrl", "title": "Analyze All Threats", "url": baseURLStr + "/dashboard"}},
					"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
					"version": "1.0",
				},
			}},
		}
		for target, subID := range teamsTargets {
			ok, errMsg := w.postJSON(target, payload)
			w.logDelivery(userID, subID, 0, "teams", ok, errMsg)
			record(ok)
		}
	}

	// Generic webhooks are machine consumers: one signed event per CVE.
	for _, it := range items {
		if it.sub.EnableWebhook && it.sub.WebhookURL != "" {
			ok, errMsg := w.sendGenericWebhook(it.sub.WebhookURL, &it.alert.CVE, it.alert.AssetName, it.alert.Email)
			w.logDelivery(userID, it.sub.ID, it.alert.CVE.ID, "webhook", ok, errMsg)
			record(ok)
		}
	}

	if attempted > 0 && succeeded == 0 {
		return fmt.Errorf("digest delivery failed on all %d channels for user %d", attempted, userID)
	}
	return nil
}

func renderDigestEmail(items []digestItem, baseURLStr string) (string, error) {
	type templateItem struct {
		CVEID     string
		AssetName string
		BuzzBadge string
		ScoreStr  string
	}

	var tmplItems []templateItem
	for _, it := range items {
		cve := it.alert.CVE
		buzzBadge := ""
		if cve.GitHubPoCCount >= 15 {
			buzzBadge = "🔥 High"
		} else if cve.GitHubPoCCount >= 6 {
			buzzBadge = "📈 Hot"
		} else if cve.GitHubPoCCount >= 2 {
			buzzBadge = "✨ New"
		}
		hasOSINT := false
		if hn, ok := cve.OSINTData["hn"].([]interface{}); ok && len(hn) > 0 {
			hasOSINT = true
		} else if r, ok := cve.OSINTData["reddit"].([]interface{}); ok && len(r) > 0 {
			hasOSINT = true
		}
		if hasOSINT {
			if buzzBadge != "" {
				buzzBadge += " | 💬 Intel"
			} else {
				buzzBadge = "💬 Intel"
			}
		}

		tmplItems = append(tmplItems, templateItem{
			CVEID:     cve.CVEID,
			AssetName: it.alert.AssetName,
			BuzzBadge: buzzBadge,
			ScoreStr:  fmt.Sprintf("%.1f", cve.CVSSScore),
		})
	}

	contentTmpl := `
		<p>Our threat monitoring systems have detected <strong>{{.ItemCount}} new vulnerabilities</strong> matching your intelligence profiles.</p>

		<div style="margin: 30px 0;">
			<table width="100%" style="border-collapse: collapse; background-color: #1c2026; border-radius: 16px; border: 1px solid #232931; overflow: hidden;">
				<thead>
					<tr style="background-color: #232931; color: #ffffff; font-size: 11px; text-transform: uppercase; letter-spacing: 0.1em;">
						<th style="padding: 15px; text-align: left;">CVE ID</th>
						<th style="padding: 15px; text-align: center;">Status</th>
						<th style="padding: 15px; text-align: right;">CVSS</th>
					</tr>
				</thead>
				<tbody>
				{{range .Items}}
					<tr>
						<td style="padding: 15px; border-bottom: 1px solid #232931;">
							<strong style="color: #00daf3;">{{.CVEID}}</strong>
							{{if .AssetName}}
								<br><span style='font-size: 11px; opacity: 0.6;'>Asset: {{.AssetName}}</span>
							{{end}}
						</td>
						<td style="padding: 15px; border-bottom: 1px solid #232931; text-align: center; font-size: 12px;">{{.BuzzBadge}}</td>
						<td style="padding: 15px; border-bottom: 1px solid #232931; text-align: right;">
							<span style="background: #1c2026; padding: 4px 10px; border-radius: 4px; font-weight: bold;">{{.ScoreStr}}</span>
						</td>
					</tr>
				{{end}}
				</tbody>
			</table>
		</div>

		<div style="text-align: center; margin-top: 30px;">
			<a href="{{.BaseURL}}/dashboard" class="btn">Analyze All Threats</a>
		</div>
	`

	data := struct {
		ItemCount int
		Items     []templateItem
		BaseURL   string
	}{
		ItemCount: len(items),
		Items:     tmplItems,
		BaseURL:   baseURLStr,
	}

	title := fmt.Sprintf("Intelligence Brief: %d New Threats", len(items))
	return RenderEmailTemplate(title, contentTmpl, data)
}
