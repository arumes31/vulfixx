package worker

import (
	"context"
	"cve-tracker/internal/models"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5"
)

var regexCache sync.Map

// regexCacheCost sums the cost of regexCache's entries. Patterns come from users, so
// the cache is bounded by size, not by count, and starts over once it is full.
var regexCacheCost atomic.Int64

const (
	maxRegexCacheCost = 1_000_000 // under 100 MB: up to 75 bytes per unit, measured
	regexBaseCost     = 100       // what even the smallest compiled pattern takes
)

func cacheRegex(pattern string, re *regexp.Regexp, cost int) {
	if regexCacheCost.Load() >= maxRegexCacheCost {
		regexCache.Clear()
		regexCacheCost.Store(0)
	}
	if _, loaded := regexCache.LoadOrStore(pattern, re); !loaded {
		regexCacheCost.Add(int64(regexBaseCost + cost))
	}
}

// maxPatternCost caps the compiled size of one pattern, see patternCost.
const maxPatternCost = 4000

// patternCost estimates the size of the compiled pattern: its characters and the bounds
// of its character classes, times the counted repeats around them, which RE2 expands.
// Both "a{1000}" x 280 and `\pL` x 600 fit in 2000 characters yet compile to megabytes.
func patternCost(re *syntax.Regexp) int {
	cost := 1 + len(re.Rune)
	for _, sub := range re.Sub {
		cost += patternCost(sub)
	}
	if re.Op == syntax.OpRepeat {
		cost *= max(re.Min, re.Max, 1)
	}
	return cost
}

func getKeywordRegex(keyword string) *regexp.Regexp {
	// \b only works next to a word character; "C++" or ".NET" would never match otherwise.
	pattern := `(?i)` + regexp.QuoteMeta(keyword)
	if keyword != "" && isWordByte(keyword[0]) {
		pattern = `(?i)\b` + regexp.QuoteMeta(keyword)
	}
	if keyword != "" && isWordByte(keyword[len(keyword)-1]) {
		pattern += `\b`
	}
	if val, ok := regexCache.Load(pattern); ok {
		return val.(*regexp.Regexp)
	}
	re := regexp.MustCompile(pattern)
	cacheRegex(pattern, re, len(pattern))
	return re
}

func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

const maxPatternLen = 2000

func getPatternRegex(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > maxPatternLen {
		return nil, fmt.Errorf("regex pattern too long (%d chars, max %d)", len(pattern), maxPatternLen)
	}

	// ⚡ Bolt: Perform cache lookup BEFORE expensive AST parsing (syntax.Parse) and ReDoS validation.
	// This avoids unnecessary CPU overhead on cache hits, maximizing cache performance.
	if val, ok := regexCache.Load(pattern); ok {
		return val.(*regexp.Regexp), nil
	}

	// Validate the syntax tree to reject patterns with excessive nesting/quantifiers (ReDoS)
	sre, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, fmt.Errorf("invalid regex pattern: %w", err)
	}
	if hasNestedQuantifiers(sre) {
		return nil, fmt.Errorf("regex pattern has nested quantifiers (ReDoS risk): %s", pattern)
	}

	cost := patternCost(sre)
	if cost > maxPatternCost {
		return nil, errors.New("regex pattern is too large: use fewer counted repetitions or Unicode classes")
	}

	// A pattern that starts with ^ also gets a "one-pass" program, which copies the next
	// character class into every ^ or group before it: megabytes that patternCost does not
	// see. The empty group in front turns that off and does not change what matches.
	re, err := regexp.Compile("(?:)" + pattern)
	if err == nil {
		cacheRegex(pattern, re, cost)
	}
	return re, err
}

// hasNestedQuantifiers returns true if the syntax tree contains quantifiers (Star/Plus/Repeat)
// nested inside other quantifiers, a common ReDoS pattern.
func hasNestedQuantifiers(re *syntax.Regexp) bool {
	return checkNested(re, false)
}

func checkNested(re *syntax.Regexp, inQuantifier bool) bool {
	isQ := isQuantifier(re.Op)
	if inQuantifier && isQ {
		return true
	}
	for _, sub := range re.Sub {
		if checkNested(sub, inQuantifier || isQ) {
			return true
		}
	}
	return false
}

func isQuantifier(op syntax.Op) bool {
	return op == syntax.OpStar || op == syntax.OpPlus || op == syntax.OpRepeat || op == syntax.OpQuest
}

// evaluateSubscriptions matches a CVE against every subscription and asset and
// alerts each matching user once. It returns an error when the CVE could not be
// evaluated or a delivery failed, so the task is retried; the alert_history claim
// taken before sending keeps a retry from alerting a user twice.
func (w *Worker) evaluateSubscriptions(ctx context.Context, payload *models.CVE) error {
	// Reload from the DB: alert payloads are built from NVD data alone and lack
	// the KEV/EPSS/PoC fields that filters compare against.
	cve := &models.CVE{ID: payload.ID}
	err := w.Pool.QueryRow(ctx, `
		SELECT cve_id, COALESCE(description, ''), COALESCE(cvss_score, 0), COALESCE(vector_string, ''), COALESCE(cisa_kev, false), COALESCE(epss_score, 0), COALESCE(cwe_id, ''), COALESCE(github_poc_count, 0), published_date, "references"
		FROM cves WHERE id = $1
	`, cve.ID).Scan(&cve.CVEID, &cve.Description, &cve.CVSSScore, &cve.VectorString, &cve.CISAKEV, &cve.EPSSScore, &cve.CWEID, &cve.GitHubPoCCount, &cve.PublishedDate, &cve.References)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("cve id %d not found: %w", cve.ID, asynq.SkipRetry)
	}
	if err != nil {
		return fmt.Errorf("reload cve id %d: %w", cve.ID, err)
	}

	notifiedUsers := make(map[int]bool)
	// Pre-fetch all users who have already been notified about this CVE to avoid N+1 queries
	// Pending claims are left to notifyIfNewWithCache, which retries until they are sent or stale.
	historyRows, err := w.Pool.Query(ctx, "SELECT user_id FROM alert_history WHERE cve_id = $1 AND status = 'sent'", cve.ID)
	if err != nil {
		return fmt.Errorf("fetch alert history for %s: %w", cve.CVEID, err)
	}
	for historyRows.Next() {
		var uid int
		if err := historyRows.Scan(&uid); err == nil {
			notifiedUsers[uid] = true
		}
	}
	historyRows.Close()

	var errs []error
	notify := func(userID int, sub models.UserSubscription, email, assetName string) {
		sent, err := w.notifyIfNewWithCache(ctx, userID, cve, sub, email, assetName, notifiedUsers)
		if err != nil {
			errs = append(errs, err)
		}
		if sent {
			notifiedUsers[userID] = true
		}
	}

	rows, err := w.Pool.Query(ctx, `
		SELECT s.id, s.user_id, s.keyword, s.min_severity, COALESCE(s.webhook_url, ''), COALESCE(s.slack_webhook_url, ''), COALESCE(s.teams_webhook_url, ''),
		       s.enable_email, s.enable_webhook, s.enable_slack, s.enable_teams, s.enable_browser_push,
		       COALESCE(s.filter_logic, ''), COALESCE(s.aggregation_mode, ''), u.email
		FROM user_subscriptions s
		JOIN users u ON s.user_id = u.id
		WHERE u.is_email_verified = TRUE
		  AND s.min_severity <= $1
		  AND (
		      s.keyword = '' OR 
		      EXISTS (
		          SELECT 1 FROM unnest(string_to_array(s.keyword, ',')) AS kw 
		          WHERE $2 ILIKE '%' || REPLACE(REPLACE(REPLACE(TRIM(kw), '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\'
		      )
		  )
		-- One alert per user and CVE: let instant monitors win over digests, deterministically.
		ORDER BY (COALESCE(s.aggregation_mode, '') IN ('', 'instant')) DESC, s.id
	`, cve.CVSSScore, cve.Description)
	if err != nil {
		return fmt.Errorf("fetch subscriptions for %s: %w", cve.CVEID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var sub models.UserSubscription
		var email string
		var webhookURL, slackURL, teamsURL string
		if err := rows.Scan(&sub.ID, &sub.UserID, &sub.Keyword, &sub.MinSeverity,
			&webhookURL, &slackURL, &teamsURL,
			&sub.EnableEmail, &sub.EnableWebhook, &sub.EnableSlack, &sub.EnableTeams, &sub.EnableBrowserPush,
			&sub.FilterLogic, &sub.AggregationMode, &email); err != nil {
			slog.Error("Error scanning subscription row", "error", err)
			continue
		}
		sub.WebhookURL = decryptWebhookURL(webhookURL)
		sub.SlackWebhookURL = decryptWebhookURL(slackURL)
		sub.TeamsWebhookURL = decryptWebhookURL(teamsURL)
		// A monitor with no deliverable channel must not claim the alert, or it
		// would block the user's other matching monitors.
		if notifiedUsers[sub.UserID] || len(alertChannels(sub)) == 0 {
			continue
		}
		if matchCVE(cve, sub) {
			notify(sub.UserID, sub, email, "")
		}
	}
	if err := rows.Err(); err != nil {
		errs = append(errs, fmt.Errorf("read subscriptions for %s: %w", cve.CVEID, err))
	}

	assetRows, err := w.Pool.Query(ctx, `
		SELECT ak.keyword, a.user_id, u.email, a.name
		FROM asset_keywords ak
		JOIN assets a ON ak.asset_id = a.id
		JOIN users u ON a.user_id = u.id
		WHERE u.is_email_verified = TRUE
		  AND (a.team_id IS NULL OR EXISTS (SELECT 1 FROM team_members tm WHERE tm.team_id = a.team_id AND tm.user_id = a.user_id))
		  AND $1 ILIKE '%' || REPLACE(REPLACE(REPLACE(ak.keyword, '\', '\\'), '%', '\%'), '_', '\_') || '%' ESCAPE '\'
	`, cve.Description)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("fetch asset keywords for %s: %w", cve.CVEID, err))...)
	}
	defer assetRows.Close()
	for assetRows.Next() {
		var keyword, email, assetName string
		var userID int
		if err := assetRows.Scan(&keyword, &userID, &email, &assetName); err != nil {
			slog.Error("Error scanning asset keyword row", "error", err)
			continue
		}
		if notifiedUsers[userID] {
			continue
		}
		if getKeywordRegex(keyword).MatchString(cve.Description) {
			// UserID is needed for the delivery log and the Acknowledge/Mute action token.
			sub := models.UserSubscription{UserID: userID, EnableEmail: true, EnableWebhook: true}
			notify(userID, sub, email, assetName)
		}
	}
	if err := assetRows.Err(); err != nil {
		errs = append(errs, fmt.Errorf("read asset keywords for %s: %w", cve.CVEID, err))
	}
	return errors.Join(errs...)
}

func matchCVE(cve *models.CVE, sub models.UserSubscription) bool {
	if sub.Keyword != "" {
		matched := slices.ContainsFunc(strings.Split(sub.Keyword, ","), func(kw string) bool {
			kw = strings.TrimSpace(kw)
			return kw != "" && getKeywordRegex(kw).MatchString(cve.Description)
		})
		if !matched {
			return false
		}
	}
	if sub.MinSeverity > 0 && cve.CVSSScore < sub.MinSeverity {
		return false
	}
	if sub.FilterLogic != "" {
		return evaluateComplexFilter(sub.FilterLogic, cve)
	}
	return true
}

// evaluateComplexFilter evaluates a boolean filter expression against a CVE.
//
// Supported variables: epss, buzz (github_poc_count), severity / cvss, cisa, and
// a trailing "regex: <pattern>" term matched against the description. Comparisons
// support >, >=, <, <=, ==, = and != operators. Terms can be combined with the
// logical operators && (AND) and || (OR); AND binds tighter than OR, e.g.
// "cisa = true && epss > 0.1 || severity >= 9" is read as
// "(cisa = true && epss > 0.1) || (severity >= 9)".
//
// The evaluator fails closed: any malformed term, unknown variable/operator, or
// invalid regex causes the whole filter to reject the CVE.
func evaluateComplexFilter(logic string, cve *models.CVE) bool {
	// Not lowercased: the regex pattern must keep its case (\D vs \d); keywords are compared case-insensitively in parseFilterTerm.
	logic = strings.TrimSpace(logic)
	if logic == "" {
		return true
	}
	tokens := strings.Fields(logic)
	result, ok := evalFilterTokens(tokens, cve)
	if !ok {
		return false // fail closed on any parse error
	}
	return result
}

// ValidateComplexFilter checks that a filter expression is well-formed so the web
// layer can reject malformed input at write time. It returns nil for an empty
// filter. A non-nil error describes the first structural problem found.
func ValidateComplexFilter(logic string) error {
	logic = strings.TrimSpace(logic)
	if logic == "" {
		return nil
	}
	if len(logic) > maxPatternLen {
		return fmt.Errorf("filter expression too long (%d chars, max %d)", len(logic), maxPatternLen)
	}
	tokens := strings.Fields(logic)
	dummy := &models.CVE{}
	expectTerm := true
	for i := 0; i < len(tokens); {
		switch tokens[i] {
		case "&&", "||":
			if expectTerm {
				return fmt.Errorf("unexpected operator %q", tokens[i])
			}
			expectTerm = true
			i++
			continue
		}
		if !expectTerm {
			return fmt.Errorf("expected && or || before %q", tokens[i])
		}
		_, consumed, ok := parseFilterTerm(tokens, i, dummy)
		if !ok {
			return fmt.Errorf("invalid filter term near %q", tokens[i])
		}
		expectTerm = false
		i += consumed
	}
	if expectTerm {
		return fmt.Errorf("filter expression ends with a dangling operator")
	}
	return nil
}

// evalFilterTokens evaluates the token stream as an OR of AND-groups.
func evalFilterTokens(tokens []string, cve *models.CVE) (bool, bool) {
	var orResult bool // accumulated value across completed AND-groups
	andResult := true // accumulated value within the current AND-group
	haveTermInAnd := false
	haveOrResult := false

	closeAndGroup := func() {
		if !haveTermInAnd {
			return
		}
		if haveOrResult {
			orResult = orResult || andResult
		} else {
			orResult = andResult
			haveOrResult = true
		}
		andResult = true
		haveTermInAnd = false
	}

	for i := 0; i < len(tokens); {
		switch tokens[i] {
		case "&&":
			i++
			continue
		case "||":
			closeAndGroup()
			i++
			continue
		}
		val, consumed, ok := parseFilterTerm(tokens, i, cve)
		if !ok {
			return false, false
		}
		if haveTermInAnd {
			andResult = andResult && val
		} else {
			andResult = val
			haveTermInAnd = true
		}
		i += consumed
	}
	closeAndGroup()

	if !haveOrResult {
		// No evaluable terms at all: impose no constraint.
		return true, true
	}
	return orResult, true
}

// parseFilterTerm parses a single term starting at index i and returns its
// boolean value, the number of tokens consumed, and whether parsing succeeded.
func parseFilterTerm(tokens []string, i int, cve *models.CVE) (value bool, consumed int, ok bool) {
	tok := strings.ToLower(tokens[i])

	// A "regex:" term greedily consumes the remainder of the expression as the
	// pattern (patterns may contain spaces), so it must be the final term.
	if strings.HasPrefix(tok, "regex:") {
		consumed = len(tokens) - i
		// Take the pattern from the original token so its case is preserved.
		pattern := tokens[i][len("regex:"):]
		if i+1 < len(tokens) {
			pattern = strings.TrimSpace(pattern + " " + strings.Join(tokens[i+1:], " "))
		}
		if pattern == "" {
			return true, consumed, true // empty pattern imposes no constraint
		}
		// (?i) keeps the case-insensitive matching filters relied on before.
		re, err := getPatternRegex("(?i)" + pattern)
		if err != nil {
			slog.Error("Complex filter regex error", "pattern", pattern, "error", err)
			return false, consumed, false // fail closed
		}
		return re.MatchString(cve.Description), consumed, true
	}

	// All other terms are "<variable> <operator> <value>".
	if i+2 >= len(tokens) {
		return false, len(tokens) - i, false // malformed / truncated term
	}
	op := tokens[i+1]
	valTok := tokens[i+2]
	consumed = 3

	switch tok {
	case "epss":
		v, err := strconv.ParseFloat(valTok, 64)
		if err != nil {
			return false, consumed, false
		}
		res, ok := compareFloat(cve.EPSSScore, op, v)
		return res, consumed, ok
	case "severity", "cvss":
		v, err := strconv.ParseFloat(valTok, 64)
		if err != nil {
			return false, consumed, false
		}
		res, ok := compareFloat(cve.CVSSScore, op, v)
		return res, consumed, ok
	case "buzz":
		v, err := strconv.Atoi(valTok)
		if err != nil {
			return false, consumed, false
		}
		res, ok := compareFloat(float64(cve.GitHubPoCCount), op, float64(v))
		return res, consumed, ok
	case "cisa":
		want := strings.EqualFold(valTok, "true")
		switch op {
		case "==", "=":
			return cve.CISAKEV == want, consumed, true
		case "!=":
			return cve.CISAKEV != want, consumed, true
		default:
			return false, consumed, false
		}
	default:
		return false, consumed, false // unknown variable: fail closed
	}
}

// compareFloat applies a comparison operator. The second return value is false
// for unrecognized operators so the caller can fail closed.
func compareFloat(actual float64, op string, want float64) (bool, bool) {
	switch op {
	case ">":
		return actual > want, true
	case ">=":
		return actual >= want, true
	case "<":
		return actual < want, true
	case "<=":
		return actual <= want, true
	case "==", "=":
		return actual == want, true
	case "!=":
		return actual != want, true
	default:
		return false, false
	}
}

// claimAlertSQL claims an alert as 'pending'. A pending claim older than 15
// minutes was left by a worker that died before delivering, so it is taken over.
const claimAlertSQL = `INSERT INTO alert_history (user_id, cve_id, sent_at, status, claimed_at) VALUES ($1, $2, NOW(), 'pending', NOW())
	ON CONFLICT (user_id, cve_id) DO UPDATE SET claimed_at = NOW()
	WHERE alert_history.status = 'pending' AND alert_history.claimed_at < NOW() - INTERVAL '15 minutes'
	RETURNING id`

// notifyIfNewWithCache alerts a user about a CVE unless they were already alerted.
// It claims the alert_history row before sending (claim-first), so concurrent
// evaluations and task retries never alert the same user twice, marks it 'sent'
// once the alert was sent or buffered, and releases it when every channel failed
// so a retry can deliver it. It reports whether the alert was sent or buffered,
// and an error only for failures worth a retry.
func (w *Worker) notifyIfNewWithCache(ctx context.Context, userID int, cve *models.CVE, sub models.UserSubscription, email, assetName string, notifiedCache map[int]bool) (bool, error) {
	if notifiedCache[userID] {
		return false, nil
	}

	// Alert flood protection: at most 50 immediate alerts (instant subscriptions
	// and critical CVEs) per user and hour. Past that, alerts go into the user's
	// daily digest instead of being dropped. Buffered digest entries are not counted.
	floodKey := fmt.Sprintf("flood_protection:%d", userID)
	counted := sendsImmediately(sub, cve)
	deferred := false
	if counted {
		count, _ := w.Redis.Incr(ctx, floodKey).Result()
		// The second condition heals a counter whose Expire was lost (Redis error or
		// crash between the two calls); without it that user would be throttled forever.
		if count == 1 || (count > 50 && w.Redis.TTL(ctx, floodKey).Val() < 0) {
			w.Redis.Expire(ctx, floodKey, 1*time.Hour)
		}
		if count > 50 {
			if count == 51 {
				slog.Warn("Flood Protection: moving further alerts into the daily digest", "user_id", userID)
			}
			sub.AggregationMode = "daily"
			deferred = true
		}
	}
	uncount := func() {
		if counted {
			w.Redis.Decr(ctx, floodKey)
		}
	}

	var claimID int
	err := w.Pool.QueryRow(ctx, claimAlertSQL, userID, cve.ID).Scan(&claimID)
	if err != nil {
		uncount()
		if !errors.Is(err, pgx.ErrNoRows) {
			return false, fmt.Errorf("claim alert for user %d, %s: %w", userID, cve.CVEID, err)
		}
		// Already claimed. A sent claim is done; a fresh pending one may belong to a
		// worker that died mid-delivery, so return an error and let the retry take it
		// over once it is stale.
		var status string
		if err := w.Pool.QueryRow(ctx, "SELECT status FROM alert_history WHERE user_id = $1 AND cve_id = $2", userID, cve.ID).Scan(&status); err != nil {
			return false, fmt.Errorf("read alert claim for user %d, %s: %w", userID, cve.CVEID, err)
		}
		if status != "sent" {
			return false, fmt.Errorf("alert for user %d, %s is claimed but not yet delivered", userID, cve.CVEID)
		}
		return false, nil
	}

	// OSINT data depends only on the CVE, not the recipient. This runs once per
	// subscriber for the same *models.CVE, so reuse whatever an earlier iteration
	// already fetched.
	if cve.OSINTData == nil {
		cve.OSINTData = w.fetchOSINTLinks(ctx, cve.CVEID)
	}

	if !w.routeAlert(ctx, userID, cve, sub, email, assetName, deferred) {
		uncount()
		if _, delErr := w.Pool.Exec(ctx, "DELETE FROM alert_history WHERE id = $1", claimID); delErr != nil {
			return false, fmt.Errorf("alert delivery failed for user %d, %s and its claim could not be released: %w", userID, cve.CVEID, delErr)
		}
		return false, fmt.Errorf("alert delivery failed for user %d, %s", userID, cve.CVEID)
	}
	// Delivered: a failure here only risks a duplicate once the pending claim expires.
	if _, err := w.Pool.Exec(ctx, "UPDATE alert_history SET status = 'sent', sent_at = NOW() WHERE id = $1", claimID); err != nil {
		slog.Error("Failed to mark alert claim as sent", "user_id", userID, "cve_id", cve.CVEID, "error", err)
	}
	return true, nil
}
