-- +goose Up
-- Alert claims are written before delivery. A claim stays 'pending' until the
-- alert was sent or buffered; a pending claim older than 15 minutes belongs to a
-- worker that died and may be re-claimed by a retry. Existing rows were sent.
ALTER TABLE alert_history ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'sent';
ALTER TABLE alert_history ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- Set once the alert job for a newly listed KEV entry was accepted by the queue,
-- so a failed enqueue is retried by the next KEV sync. Entries already in KEV
-- are marked as handled so the deploy does not alert on them.
ALTER TABLE cves ADD COLUMN IF NOT EXISTS kev_alert_enqueued_at TIMESTAMPTZ;
UPDATE cves SET kev_alert_enqueued_at = now() WHERE cisa_kev = true AND kev_alert_enqueued_at IS NULL;

-- +goose Down
ALTER TABLE cves DROP COLUMN IF EXISTS kev_alert_enqueued_at;
ALTER TABLE alert_history DROP COLUMN IF EXISTS claimed_at;
ALTER TABLE alert_history DROP COLUMN IF EXISTS status;
