package worker

import (
	"context"
	"cve-tracker/internal/models"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var defaultCISAKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type CISAKEVResponse struct {
	Vulnerabilities []struct {
		CVEID                      string `json:"cveID"`
		VulnerabilityName          string `json:"vulnerabilityName"`
		DateAdded                  string `json:"dateAdded"`
		ShortDescription           string `json:"shortDescription"`
		RequiredAction             string `json:"requiredAction"`
		DueDate                    string `json:"dueDate"`
		KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		VendorProject              string `json:"vendorProject"`
		Product                    string `json:"product"`
	} `json:"vulnerabilities"`
}

func (w *Worker) fetchCISAKEVPeriodically(ctx context.Context) {
	w.waitUntilNextRun(ctx, "cisa_kev_sync", 24*time.Hour, 5*time.Minute)
	w.runWithLock(ctx, "cisa_kev_sync", 30*time.Minute, w.fetchFromCISAKEV)
	ticker := w.TickerFactory(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.Chan():
			w.runWithLock(ctx, "cisa_kev_sync", 30*time.Minute, w.fetchFromCISAKEV)
		}
	}
}

func (w *Worker) fetchFromCISAKEV(ctx context.Context) {
	slog.Info("Worker: [SYNC] Fetching CISA KEV catalog...")
	req, err := http.NewRequestWithContext(ctx, "GET", defaultCISAKEVURL, nil)
	if err != nil {
		slog.Error("Worker: [ERROR] Failed to create CISA KEV request", "error", err)
		return
	}
	resp, err := w.HTTP.Do(req)
	if err != nil {
		slog.Error("Worker: [ERROR] Failed to fetch CISA KEV", "error", err)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		slog.Error("Worker: [ERROR] CISA KEV API returned error status", "status", resp.StatusCode)
		return
	}

	if clStr := resp.Header.Get("Content-Length"); clStr != "" {
		if cl, err := strconv.ParseInt(clStr, 10, 64); err == nil && cl > 50*1024*1024 {
			slog.Error("Worker: [ERROR] CISA KEV feed too large", "size_bytes", cl)
			return
		}
	}

	const maxSize = 50 * 1024 * 1024
	limitReader := io.LimitReader(resp.Body, int64(maxSize)+1)
	bodyBytes, err := io.ReadAll(limitReader)
	if err != nil {
		slog.Error("Worker: [ERROR] Failed to read CISA KEV body", "error", err)
		return
	}

	if len(bodyBytes) > maxSize {
		slog.Error("Worker: [ERROR] CISA KEV feed exceeded 50MB limit")
		return
	}

	var kevResp CISAKEVResponse
	if err := json.Unmarshal(bodyBytes, &kevResp); err != nil {
		slog.Error("Worker: [ERROR] Failed to unmarshal CISA KEV JSON", "error", err)
		return
	}

	total := len(kevResp.Vulnerabilities)
	slog.Info("Worker: [SYNC] Updating CISA KEV records...", "count", total)

	// Newly listed = added by CISA in the last 30 days, or since a week before the
	// last successful sync if that is longer ago (an outage must not lose additions).
	cutoff := time.Now().AddDate(0, 0, -30)
	var lastSync time.Time
	err = w.Pool.QueryRow(ctx, "SELECT last_run FROM worker_sync_stats WHERE task_name = 'cisa_kev_sync'").Scan(&lastSync)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		// Syncing without the baseline would advance last_run and lose the outage window.
		slog.Error("Worker: [ERROR] Failed to read last CISA KEV sync", "error", err)
		return
	}
	if err == nil && lastSync.AddDate(0, 0, -7).Before(cutoff) {
		cutoff = lastSync.AddDate(0, 0, -7)
	}

	tx, err := w.Pool.Begin(ctx)
	if err != nil {
		slog.Error("Worker: [ERROR] Failed to start KEV transaction", "error", err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// CVEs that newly enter KEV are re-evaluated for alerts, since "cisa = true"
	// filters could not match when the CVE was first synced. The first sync (no KEV
	// rows yet) would flip the whole catalog, so it alerts on nothing.
	var firstSync bool
	if err := tx.QueryRow(ctx, "SELECT NOT EXISTS (SELECT 1 FROM cves WHERE cisa_kev = true)").Scan(&firstSync); err != nil {
		slog.Error("Worker: [ERROR] Failed to read current CISA KEV set", "error", err)
		return
	}

	// Optimization: Reset and then set true only for those in the feed
	if _, err := tx.Exec(ctx, "UPDATE cves SET cisa_kev = false, cisa_ransomware = false WHERE cisa_kev = true OR cisa_ransomware = true"); err != nil {
		slog.Error("Worker: [ERROR] Failed to reset CISA KEV status in DB", "error", err)
		return
	}

	batchSize := 200
	for i := 0; i < total; i += batchSize {
		end := i + batchSize
		if end > total {
			end = total
		}
		ids := make([]string, 0, end-i)
		ransomIds := make([]string, 0)
		kevDataMap := make(map[string]models.JSONBMap, end-i)
		for _, v := range kevResp.Vulnerabilities[i:end] {
			ids = append(ids, v.CVEID)
			if strings.EqualFold(v.KnownRansomwareCampaignUse, "known") {
				ransomIds = append(ransomIds, v.CVEID)
			}
			kevDataMap[v.CVEID] = models.JSONBMap{
				"vulnerability_name": v.VulnerabilityName,
				"date_added":         v.DateAdded,
				"short_description":  v.ShortDescription,
				"required_action":    v.RequiredAction,
				"due_date":           v.DueDate,
				"known_ransomware":   v.KnownRansomwareCampaignUse,
				"vendor_project":     v.VendorProject,
				"product":            v.Product,
			}
		}
		_, err := tx.Exec(ctx, "UPDATE cves SET cisa_kev = true WHERE cve_id = ANY($1)", ids)
		if err != nil {
			slog.Error("Worker: [ERROR] Failed to update KEV batch", "error", err)
			return
		}
		if len(ransomIds) > 0 {
			_, err = tx.Exec(ctx, "UPDATE cves SET cisa_ransomware = true WHERE cve_id = ANY($1)", ransomIds)
			if err != nil {
				slog.Error("Worker: [ERROR] Failed to update Ransomware batch", "error", err)
				return
			}
		}
		// Bulk-update cisa_kev_data for the batch in a single statement (unnest
		// pattern, same as the EPSS sync) instead of one UPDATE per row.
		kevIDs := make([]string, 0, len(ids))
		kevJSON := make([]string, 0, len(ids))
		for _, cveID := range ids {
			data, err := json.Marshal(kevDataMap[cveID])
			if err != nil {
				slog.Error("Worker: [ERROR] Failed to marshal KEV data for CVE", "cve_id", cveID, "error", err)
				continue
			}
			kevIDs = append(kevIDs, cveID)
			kevJSON = append(kevJSON, string(data))
		}
		if len(kevIDs) > 0 {
			_, err = tx.Exec(ctx, `
				UPDATE cves SET cisa_kev_data = u.kev_data::jsonb
				FROM (SELECT unnest($1::text[]) AS cve_id, unnest($2::text[]) AS kev_data) AS u
				WHERE cves.cve_id = u.cve_id`, kevIDs, kevJSON)
			if err != nil {
				slog.Error("Worker: [ERROR] Failed to bulk update KEV data batch", "error", err)
				if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
					slog.Error("Worker: [ERROR] Failed to rollback KEV transaction", "error", rollbackErr)
				}
				return
			}
		}
	}
	// Newly added = in KEV, alert not yet enqueued, and listed by CISA after the
	// cutoff (see above): rows inserted by an NVD backfill also flip to KEV and must
	// not alert on old CVEs. kev_alert_enqueued_at is set only once the queue took
	// the job, so a failed enqueue is retried by the next sync.
	var recentlyListed []string
	for _, v := range kevResp.Vulnerabilities {
		if added, err := time.Parse("2006-01-02", v.DateAdded); err == nil && added.After(cutoff) {
			recentlyListed = append(recentlyListed, v.CVEID)
		}
	}
	var newlyAdded []models.CVE
	if firstSync {
		if _, err := tx.Exec(ctx, "UPDATE cves SET kev_alert_enqueued_at = NOW() WHERE cisa_kev = true AND kev_alert_enqueued_at IS NULL"); err != nil {
			slog.Error("Worker: [ERROR] Failed to mark initial KEV entries as handled", "error", err)
			return
		}
	} else if len(recentlyListed) > 0 {
		rows, err := tx.Query(ctx, "SELECT id, cve_id FROM cves WHERE cisa_kev = true AND kev_alert_enqueued_at IS NULL AND cve_id = ANY($1)", recentlyListed)
		if err != nil {
			slog.Error("Worker: [ERROR] Failed to read newly added KEV entries", "error", err)
			return
		}
		for rows.Next() {
			var c models.CVE
			if err := rows.Scan(&c.ID, &c.CVEID); err == nil {
				newlyAdded = append(newlyAdded, c)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			slog.Error("Worker: [ERROR] Failed to read newly added KEV entries", "error", err)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		slog.Error("Worker: [ERROR] Failed to commit KEV transaction", "error", err)
		return
	}
	var enqueued []int
	for _, c := range newlyAdded {
		if err := w.enqueueAlertsForCVE(ctx, c); err != nil {
			slog.Error("Worker: [ERROR] Failed to enqueue alerts for new KEV entry", "cve_id", c.CVEID, "error", err)
			continue
		}
		enqueued = append(enqueued, c.ID)
	}
	if len(enqueued) > 0 {
		// If this fails the next sync enqueues again; alert_history claims stop duplicate alerts.
		if _, err := w.Pool.Exec(ctx, "UPDATE cves SET kev_alert_enqueued_at = NOW() WHERE id = ANY($1)", enqueued); err != nil {
			slog.Error("Worker: [ERROR] Failed to record enqueued KEV alerts", "error", err)
		}
	}
	w.updateTaskStats(ctx, "cisa_kev_sync")
	slog.Info("Worker: [SYNC] CISA KEV update complete.")
}
