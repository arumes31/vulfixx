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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

var (
	bufferTimeHigh     = 1 * time.Minute
	bufferTimeStandard = 5 * time.Minute
	// clockNow is the clock flush windows are computed from; tests replace it.
	clockNow = time.Now
	// maxFlushItems caps the alerts one flush delivers; the rest stay buffered
	// and get a follow-up flush.
	maxFlushItems = 100
	// recoveryBackoff is the first wait after a failed buffer recovery; it doubles up to 5 minutes.
	recoveryBackoff = 5 * time.Second
)

// flushAlertBufferTask delivers a user's buffered (digest) alerts.
const flushAlertBufferTask = "task:flush_alert_buffer"

// legacyBufferMode names the pre-split buffer key alert_buffer:<uid>, which held
// every mode of a user; it is still drained for entries written before the split.
const legacyBufferMode = "legacy"

// bufferedAlert is one entry of a user's alert_buffer list. Only the subscription
// id is stored, never the subscription itself, so decrypted webhook URLs are not
// written to Redis; the subscription is reloaded at flush time.
type bufferedAlert struct {
	CVE       models.CVE `json:"cve"`
	Email     string     `json:"-"` // loaded when the buffer is flushed
	AssetName string     `json:"asset_name"`
	SubID     int        `json:"sub_id"`
	// Sub is only set on entries buffered before sub_id existed.
	Sub *models.UserSubscription `json:"sub,omitempty"`
	// Only restricts delivery to these channels. It is set when an alert is kept
	// for a retry after only some of its channels failed.
	Only []string `json:"only,omitempty"`
}

// flushPayload identifies one flush: a user's buffer for one aggregation mode
// and the window it closes. Tasks scheduled before the split carry only user_id.
type flushPayload struct {
	UserID    int    `json:"user_id"`
	Mode      string `json:"mode,omitempty"`
	WindowEnd int64  `json:"window_end,omitempty"`
}

func bufferKey(userID int, mode string) string {
	if mode == legacyBufferMode {
		return fmt.Sprintf("alert_buffer:%d", userID)
	}
	return fmt.Sprintf("alert_buffer:%d:%s", userID, mode)
}

// inflightKey holds the batch a flush task is delivering. It is unique per task
// (the task id is derived from the same fields), so two tasks never share one.
func (p flushPayload) inflightKey() string {
	return fmt.Sprintf("alert_buffer_inflight:%d:%s:%d", p.UserID, p.Mode, p.WindowEnd)
}

func (p flushPayload) taskID() string {
	return fmt.Sprintf("alert_flush:%d:%s:%d", p.UserID, p.Mode, p.WindowEnd)
}

// windowEnd is the end of the current window of the given length.
func windowEnd(window time.Duration) time.Time {
	return clockNow().Truncate(window).Add(window)
}

func (w *Worker) bufferAlert(ctx context.Context, userID int, cve *models.CVE, sub models.UserSubscription, email, assetName string) bool {
	return w.routeAlert(ctx, userID, cve, sub, email, assetName, false)
}

// sendsImmediately reports whether an alert skips the buffer: instant
// subscriptions and critical CVEs (CVSS >= 9) are sent at once.
func sendsImmediately(sub models.UserSubscription, cve *models.CVE) bool {
	return sub.AggregationMode == "instant" || sub.AggregationMode == "" || cve.CVSSScore >= 9.0
}

// routeAlert sends or buffers an alert. deferred (flood protection) buffers it
// in sub.AggregationMode even when it would otherwise be sent at once.
func (w *Worker) routeAlert(ctx context.Context, userID int, cve *models.CVE, sub models.UserSubscription, email, assetName string, deferred bool) bool {
	// Mode-Based Routing:
	if !deferred && sendsImmediately(sub, cve) {
		return w.sendAlert(ctx, sub, cve, email, assetName)
	}

	key := bufferKey(userID, sub.AggregationMode)
	data := map[string]interface{}{
		"id":         fmt.Sprintf("%d_%d", time.Now().UnixNano(), userID), // Unique ID for safe LRem
		"cve":        cve,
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
	at := windowEnd(bufferTime)
	p := flushPayload{UserID: userID, Mode: sub.AggregationMode, WindowEnd: at.Unix()}
	if err := w.scheduleBufferFlush(ctx, p, at); err != nil {
		log.Printf("Error scheduling alert buffer flush for user %d: %v", userID, err)
		// Rollback the pushed alert
		removed, rErr := w.Redis.LRem(ctx, key, 1, blob).Result()
		if rErr != nil {
			// The alert may still be buffered; keep the claim so a retry cannot buffer
			// it twice. The next flush of this buffer or the startup recovery sends it.
			log.Printf("Error rolling back pushed alert for %s, leaving it buffered: %v", key, rErr)
			return true
		}
		// Nothing removed: a running flush already took the alert and delivers it.
		return removed == 0
	}
	return true
}

// scheduleBufferFlush makes sure a flush of the buffer runs at processAt. The
// flush is a persisted asynq task, so a restart does not lose it. The task id
// includes the window end: alerts in the same window share one task, and a
// running or archived task never blocks the next window.
func (w *Worker) scheduleBufferFlush(ctx context.Context, p flushPayload, processAt time.Time) error {
	if w.AsynqClient == nil {
		return errors.New("no asynq client to schedule alert buffer flush")
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return err
	}
	enqueue := func() error {
		_, err := w.AsynqClient.EnqueueContext(ctx, asynq.NewTask(flushAlertBufferTask, payload),
			asynq.ProcessAt(processAt), asynq.TaskID(p.taskID()), asynq.MaxRetry(10))
		return err
	}
	err = enqueue()
	if !errors.Is(err, asynq.ErrTaskIDConflict) {
		return err
	}
	// Already scheduled for this window, unless that task was archived after its
	// last retry: its id would then block the batch forever, so run it again.
	uc, ok := w.Redis.(redis.UniversalClient)
	if !ok {
		return nil
	}
	insp := asynq.NewInspectorFromRedisClient(uc)
	info, err := insp.GetTaskInfo("default", p.taskID())
	switch {
	case errors.Is(err, asynq.ErrTaskNotFound):
		// Finished between the two calls: schedule a fresh one for what is left.
		if err := enqueue(); err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
			return err
		}
		return nil
	case err != nil:
		return fmt.Errorf("inspect alert flush task %s: %w", p.taskID(), err)
	case info.State == asynq.TaskStateArchived:
		return insp.RunTask("default", p.taskID())
	}
	return nil
}

func (w *Worker) handleFlushAlertBufferTask(ctx context.Context, t *asynq.Task) error {
	var p flushPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil || p.UserID == 0 {
		return fmt.Errorf("invalid flush payload: %v: %w", err, asynq.SkipRetry)
	}
	inflight := p.inflightKey()
	if p.Mode == "" {
		// Scheduled before buffers were split by mode: drain the legacy key. Its
		// window end is unknown, so the task id keeps the in-flight key unique.
		p.Mode = legacyBufferMode
		id, _ := asynq.GetTaskID(ctx)
		inflight = "alert_buffer_inflight:legacy:" + id
	}
	return w.processUserBuffer(ctx, p, inflight)
}

// scheduleExistingBuffers schedules a flush for every buffer and in-flight batch
// already in Redis, so entries left by a previous process are delivered after a
// restart or deploy. It retries with backoff until it succeeds or ctx ends.
func (w *Worker) scheduleExistingBuffers(ctx context.Context) {
	if w.Redis == nil || w.AsynqClient == nil {
		return
	}
	backoff := recoveryBackoff
	for {
		err := w.recoverBuffers(ctx)
		if err == nil {
			return
		}
		slog.Error("Worker: failed to recover alert buffers, retrying", "error", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

// recoverBuffers is one pass of scheduleExistingBuffers; it is idempotent
// because flush task ids conflict with already scheduled ones.
// Old-format buffers (written by the in-memory timer, which a restart lost) are
// flushed within a minute; other buffers already have a persisted flush task and
// only get a daily backstop, so a deploy does not send pending digests early.
// shortcut: SCAN only covers one node on Redis Cluster; extend if cluster mode is used for buffers.
func (w *Worker) recoverBuffers(ctx context.Context) error {
	var errs []error
	iter := w.Redis.Scan(ctx, 0, "alert_buffer:*", 100).Iterator()
	for key := range iter.Vals(ctx) {
		uidStr, mode, split := strings.Cut(strings.TrimPrefix(key, "alert_buffer:"), ":")
		uid, err := strconv.Atoi(uidStr)
		if err != nil || (split && mode == "") {
			continue
		}
		if !split {
			mode = legacyBufferMode
		}
		at := windowEnd(24 * time.Hour)
		if head, _ := w.Redis.LIndex(ctx, key, 0).Result(); !split && strings.Contains(head, `"sub":{`) {
			at = windowEnd(bufferTimeHigh)
		}
		if err := w.scheduleBufferFlush(ctx, flushPayload{UserID: uid, Mode: mode, WindowEnd: at.Unix()}, at); err != nil {
			errs = append(errs, fmt.Errorf("schedule flush for %s: %w", key, err))
		}
	}
	if err := iter.Err(); err != nil {
		errs = append(errs, fmt.Errorf("scan alert buffers: %w", err))
	}

	// An in-flight batch whose task is gone is re-run under the same task id;
	// while the task still exists (pending, retrying or active) the id conflicts.
	// Legacy in-flight keys are named by task id and are left to asynq's retries.
	iter = w.Redis.Scan(ctx, 0, "alert_buffer_inflight:*", 100).Iterator()
	for key := range iter.Vals(ctx) {
		parts := strings.Split(strings.TrimPrefix(key, "alert_buffer_inflight:"), ":")
		if len(parts) != 3 {
			continue
		}
		uid, uErr := strconv.Atoi(parts[0])
		end, eErr := strconv.ParseInt(parts[2], 10, 64)
		if uErr != nil || eErr != nil {
			continue
		}
		p := flushPayload{UserID: uid, Mode: parts[1], WindowEnd: end}
		if err := w.scheduleBufferFlush(ctx, p, clockNow().Add(bufferTimeHigh)); err != nil {
			errs = append(errs, fmt.Errorf("schedule flush for %s: %w", key, err))
		}
	}
	if err := iter.Err(); err != nil {
		errs = append(errs, fmt.Errorf("scan in-flight alert batches: %w", err))
	}
	return errors.Join(errs...)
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

// takeBatchScript moves up to ARGV[1] alerts from the buffer (KEYS[1]) into the
// task's in-flight key (KEYS[2]) unless that key already holds a batch, and
// returns the in-flight batch. A retry after a crash therefore delivers the
// batch it was working on before taking new alerts.
// shortcut: both keys must hash to one slot on Redis Cluster; add a hash tag if cluster mode is used.
var takeBatchScript = redis.NewScript(`
if redis.call('EXISTS', KEYS[2]) == 0 then
	local items = redis.call('LRANGE', KEYS[1], 0, tonumber(ARGV[1]) - 1)
	if #items > 0 then
		redis.call('RPUSH', KEYS[2], unpack(items))
		redis.call('LTRIM', KEYS[1], #items, -1)
	end
end
return redis.call('LRANGE', KEYS[2], 0, -1)
`)

// processUserBuffer delivers a batch of the user's buffered alerts. The batch
// stays in the in-flight key until the outcome is recorded: delivered alerts are
// dropped, alerts whose channels failed are kept (restricted to those channels)
// and an error is returned so asynq retries; the last attempt drops them.
func (w *Worker) processUserBuffer(ctx context.Context, p flushPayload, inflight string) error {
	key := bufferKey(p.UserID, p.Mode)
	blobs, err := takeBatchScript.Run(ctx, w.Redis, []string{key, inflight}, maxFlushItems).StringSlice()
	if err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("take alert buffer for user %d: %w", p.UserID, err)
	}
	if len(blobs) == 0 {
		return nil
	}

	retry, deliverErr := w.deliverBufferedAlerts(ctx, p.UserID, blobs)

	// Record the outcome even when ctx was cancelled mid-delivery, or a retry
	// would resend the alerts that were delivered.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if len(retry) > 0 && isLastAttempt(ctx) {
		slog.Error("Worker: dropping alerts that failed on every attempt", "user_id", p.UserID, "count", len(retry), "error", deliverErr)
		retry = nil
	}
	pipe := w.Redis.TxPipeline()
	pipe.Del(rctx, inflight)
	if len(retry) > 0 {
		vals := make([]interface{}, len(retry))
		for i, b := range retry {
			vals[i] = b
		}
		pipe.RPush(rctx, inflight, vals...)
	}
	if _, err := pipe.Exec(rctx); err != nil {
		return errors.Join(deliverErr, fmt.Errorf("record alert delivery for user %d: %w", p.UserID, err))
	}

	// Alerts left over by the per-flush cap get their own flush shortly. If that
	// cannot be scheduled, fail so the retry takes them (the batch is already recorded).
	n, err := w.Redis.LLen(rctx, key).Result()
	if err != nil {
		return errors.Join(deliverErr, fmt.Errorf("check remaining alerts for user %d: %w", p.UserID, err))
	}
	if n > 0 {
		at := windowEnd(bufferTimeHigh)
		if err := w.scheduleBufferFlush(rctx, flushPayload{UserID: p.UserID, Mode: p.Mode, WindowEnd: at.Unix()}, at); err != nil {
			return errors.Join(deliverErr, fmt.Errorf("schedule follow-up alert flush for user %d: %w", p.UserID, err))
		}
	}
	return deliverErr
}

// isLastAttempt reports whether the running asynq task has no retries left.
func isLastAttempt(ctx context.Context) bool {
	retried, ok1 := asynq.GetRetryCount(ctx)
	maxRetry, ok2 := asynq.GetMaxRetry(ctx)
	return ok1 && ok2 && retried >= maxRetry
}

type digestItem struct {
	alert bufferedAlert
	sub   *models.UserSubscription // with channels masked by alert.Only
}

// restrictChannels disables every channel not listed in only (nil keeps all).
func restrictChannels(sub models.UserSubscription, only []string) models.UserSubscription {
	if len(only) == 0 {
		return sub
	}
	// Intersect with the current flags: a channel the user disabled since stays off.
	sub.EnableEmail = sub.EnableEmail && slices.Contains(only, "email")
	sub.EnableWebhook = sub.EnableWebhook && slices.Contains(only, "webhook")
	sub.EnableSlack = sub.EnableSlack && slices.Contains(only, "slack")
	sub.EnableTeams = sub.EnableTeams && slices.Contains(only, "teams")
	sub.EnableBrowserPush = false
	return sub
}

// retryEntry re-encodes an alert restricted to the channels that failed. The
// subscription is referenced by id only, so no webhook URL is written to Redis.
func retryEntry(it digestItem, failed []string) (string, error) {
	a := it.alert
	if a.Sub != nil {
		a.SubID, a.Sub = a.Sub.ID, nil
	}
	a.Only = failed
	b, err := json.Marshal(a)
	return string(b), err
}

// digestDestination is one place a digest goes: an email address or a webhook
// URL, with the items whose subscription enabled that channel for it.
type digestDestination struct {
	channel string // email, slack, teams or webhook
	target  string
	subID   int // for the delivery log
	items   []int
}

// deliverBufferedAlerts delivers a batch and returns the entries to retry
// (alerts restricted to their failed channels) with an error when any failed.
// A failure before delivery started returns the whole batch.
func (w *Worker) deliverBufferedAlerts(ctx context.Context, userID int, blobs []string) ([]string, error) {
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
				return blobs, fmt.Errorf("load subscription %d: %w", subID, err)
			}
			sub = loaded // nil when the subscription was deleted: drop its alerts
			subs[subID] = sub
		}
		if sub != nil {
			masked := restrictChannels(*sub, a.Only)
			items = append(items, digestItem{alert: a, sub: &masked})
		}
	}
	if len(items) == 0 {
		return nil, nil
	}

	// The address is read now, not when the alerts were buffered: it may have changed
	// since, and nothing is sent once the account is gone.
	var email string
	err := w.Pool.QueryRow(ctx, "SELECT email FROM users WHERE id = $1", userID).Scan(&email)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return blobs, fmt.Errorf("load email of user %d: %w", userID, err)
	}
	for i := range items {
		items[i].alert.Email = email
	}

	failed := make([][]string, len(items)) // failed channels per item
	if len(items) == 1 {
		it := items[0]
		failed[0], _ = w.deliverAlert(ctx, *it.sub, &it.alert.CVE, it.alert.Email, it.alert.AssetName)
	} else {
		if err := w.deliverDigest(ctx, userID, items, failed); err != nil {
			return blobs, err
		}
	}

	var retry []string
	for i, chans := range failed {
		if len(chans) == 0 {
			continue
		}
		entry, err := retryEntry(items[i], chans)
		if err != nil {
			log.Printf("Error re-encoding alert for retry: %v", err)
			continue
		}
		retry = append(retry, entry)
	}
	if len(retry) > 0 {
		return retry, fmt.Errorf("alert delivery failed for %d of %d buffered alerts of user %d", len(retry), len(items), userID)
	}
	return nil, nil
}

// deliverDigest sends each destination a digest of only the items whose
// subscription enabled that channel, deduplicating shared URLs, and records
// failed channels per item in failed.
func (w *Worker) deliverDigest(ctx context.Context, userID int, items []digestItem, failed [][]string) error {
	var dests []*digestDestination
	byKey := make(map[string]*digestDestination)
	add := func(channel, target string, subID, i int) {
		if target == "" {
			return
		}
		k := channel + "\x00" + target
		d, ok := byKey[k]
		if !ok {
			d = &digestDestination{channel: channel, target: target, subID: subID}
			byKey[k] = d
			dests = append(dests, d)
		}
		d.items = append(d.items, i)
	}
	for i, it := range items {
		if it.sub.EnableEmail {
			add("email", it.alert.Email, 0, i)
		}
		if it.sub.EnableSlack {
			add("slack", it.sub.SlackWebhookURL, it.sub.ID, i)
		}
		if it.sub.EnableTeams {
			add("teams", it.sub.TeamsWebhookURL, it.sub.ID, i)
		}
		if it.sub.EnableWebhook {
			add("webhook", it.sub.WebhookURL, it.sub.ID, i)
		}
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

	for _, d := range dests {
		subset := make([]digestItem, len(d.items))
		for j, i := range d.items {
			subset[j] = items[i]
		}
		ok := true
		switch d.channel {
		case "email":
			body, err := renderDigestEmail(subset, baseURLStr)
			if err != nil {
				return fmt.Errorf("render digest for user %d: %w", userID, err)
			}
			if err := w.Mailer.SendEmail(d.target, "Threat Brief: Multiple Vulnerabilities Detected", body); err != nil {
				log.Printf("Failed to send threat brief to %s: %v", security.MaskEmail(d.target), err)
				w.logDelivery(userID, 0, 0, "email", false, err.Error())
				ok = false
			} else {
				w.logDelivery(userID, 0, 0, "email", true, "")
			}
		case "slack":
			var errMsg string
			ok, errMsg = w.postJSON(ctx, d.target, map[string]interface{}{"text": slackDigest(subset, baseURLStr)})
			w.logDelivery(userID, d.subID, 0, "slack", ok, errMsg)
		case "teams":
			var errMsg string
			ok, errMsg = w.postJSON(ctx, d.target, teamsDigest(subset, baseURLStr))
			w.logDelivery(userID, d.subID, 0, "teams", ok, errMsg)
		case "webhook":
			// Generic webhooks are machine consumers: one signed event per CVE.
			for _, i := range d.items {
				it := items[i]
				sent, errMsg := w.sendGenericWebhook(ctx, userID, d.target, &it.alert.CVE, it.alert.AssetName, it.alert.Email)
				w.logDelivery(userID, it.sub.ID, it.alert.CVE.ID, "webhook", sent, errMsg)
				if !sent {
					failed[i] = append(failed[i], "webhook")
				}
			}
			continue
		}
		if !ok {
			for _, i := range d.items {
				failed[i] = append(failed[i], d.channel)
			}
		}
	}
	return nil
}

func digestTitle(n int) string {
	return fmt.Sprintf("Intelligence Brief: %d New Threats Detected", n)
}

func slackDigest(items []digestItem, baseURLStr string) string {
	var msg strings.Builder
	fmt.Fprintf(&msg, "🛡️ *%s*\n\n", digestTitle(len(items)))
	for _, it := range items {
		if it.alert.AssetName != "" {
			fmt.Fprintf(&msg, "• *%s* (CVSS: %.1f) - %s\n", it.alert.CVE.CVEID, it.alert.CVE.CVSSScore, it.alert.AssetName)
		} else {
			fmt.Fprintf(&msg, "• *%s* (CVSS: %.1f)\n", it.alert.CVE.CVEID, it.alert.CVE.CVSSScore)
		}
	}
	fmt.Fprintf(&msg, "\n<%s/dashboard|Analyze in Command Console>", baseURLStr)
	return msg.String()
}

func teamsDigest(items []digestItem, baseURLStr string) map[string]interface{} {
	msg := digestTitle(len(items)) + "\n\n"
	for _, it := range items {
		msg += fmt.Sprintf("- %s (CVSS: %.1f)\n", it.alert.CVE.CVEID, it.alert.CVE.CVSSScore)
	}
	return map[string]interface{}{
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
