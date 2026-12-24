-- +goose Up
-- The OSV and GreyNoise syncs pick the stalest CVEs first; these indexes serve that ORDER BY.
CREATE INDEX IF NOT EXISTS idx_cves_osv_last_updated ON cves (osv_last_updated ASC NULLS FIRST);
CREATE INDEX IF NOT EXISTS idx_cves_greynoise_last_updated ON cves (greynoise_last_updated ASC NULLS FIRST);

-- +goose Down
DROP INDEX IF EXISTS idx_cves_greynoise_last_updated;
DROP INDEX IF EXISTS idx_cves_osv_last_updated;
