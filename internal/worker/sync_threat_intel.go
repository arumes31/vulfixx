package worker

import (
	"context"
	"cve-tracker/internal/models"
	"log/slog"
	"time"
)

func (w *Worker) syncThreatIntelPeriodically(ctx context.Context) {
	w.waitUntilNextRun(ctx, "threat_intel_sync", 24*time.Hour, 5*time.Minute)
	w.runWithLock(ctx, "threat_intel_sync", 30*time.Minute, w.syncThreatIntel)
	ticker := w.TickerFactory(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.Chan():
			w.runWithLock(ctx, "threat_intel_sync", 30*time.Minute, w.syncThreatIntel)
		}
	}
}

func (w *Worker) syncThreatIntel(ctx context.Context) {
	slog.Info("Worker: [SYNC] Starting Threat Intel synchronization...")
	// Curated built-in associations only. The former remote feed lived in a GitHub
	// namespace nobody owned, so whoever registered it could have labelled any CVE.
	// Add a feed back only from a source we control, pinned to a commit.
	associations := []models.ThreatAssociation{
		{CVEID: "CVE-2021-34473", EntityName: "Lazarus Group", EntityType: "threat_actor", Source: "MITRE CTI"},
		{CVEID: "CVE-2021-34473", EntityName: "LockBit", EntityType: "ransomware", Source: "CISA StopRansomware"},
		{CVEID: "CVE-2021-44228", EntityName: "Lazarus Group", EntityType: "threat_actor", Source: "MITRE CTI"},
		{CVEID: "CVE-2021-44228", EntityName: "Conti", EntityType: "ransomware", Source: "CISA StopRansomware"},
		{CVEID: "CVE-2019-11510", EntityName: "REvil", EntityType: "ransomware", Source: "CISA StopRansomware"},
		{CVEID: "CVE-2019-11510", EntityName: "APT29", EntityType: "threat_actor", Source: "MITRE CTI"},
		{CVEID: "CVE-2020-0601", EntityName: "APT41", EntityType: "threat_actor", Source: "MITRE CTI"},
		{CVEID: "CVE-2023-38831", EntityName: "Sandworm", EntityType: "threat_actor", Source: "MITRE CTI"},
		{CVEID: "CVE-2023-38831", EntityName: "CL0P", EntityType: "ransomware", Source: "CISA StopRansomware"},
		{CVEID: "CVE-2023-23397", EntityName: "APT28", EntityType: "threat_actor", Source: "MITRE CTI"},
		{CVEID: "CVE-2023-4966", EntityName: "LockBit", EntityType: "ransomware", Source: "CISA StopRansomware"},
	}

	tx, err := w.Pool.Begin(ctx)
	if err != nil {
		slog.Error("Worker: [ERROR] Failed to start Threat Intel transaction", "error", err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// This sync is the table's only writer: clear it so rows an earlier version
	// took from the remote feed do not outlive the feed's removal.
	if _, err := tx.Exec(ctx, "DELETE FROM cve_threat_associations"); err != nil {
		slog.Error("Worker: [ERROR] Failed to clear threat associations", "error", err)
		return
	}

	for _, assoc := range associations {
		_, err := tx.Exec(ctx, `
			INSERT INTO cve_threat_associations (cve_id, entity_name, entity_type, source)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (cve_id, entity_name, entity_type) DO NOTHING
		`, assoc.CVEID, assoc.EntityName, assoc.EntityType, assoc.Source)
		if err != nil {
			slog.Error("Worker: [ERROR] Failed to insert threat association", "cve_id", assoc.CVEID, "entity", assoc.EntityName, "error", err)
			return
		}
	}

	if err := tx.Commit(ctx); err != nil {
		slog.Error("Worker: [ERROR] Failed to commit Threat Intel transaction", "error", err)
		return
	}

	w.updateTaskStats(ctx, "threat_intel_sync")
	slog.Info("Worker: [SYNC] Threat Intel synchronization complete.", "processed_count", len(associations))
}
