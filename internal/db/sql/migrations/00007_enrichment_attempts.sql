-- +goose Up
-- Set by the intelligence enrichment job on every attempt. The job skips CVEs
-- attempted in the last 7 days and takes never-attempted ones first, so rows the
-- LLM and heuristics cannot resolve stop being re-selected ahead of the backlog.
ALTER TABLE cves ADD COLUMN IF NOT EXISTS enrichment_attempted_at TIMESTAMPTZ;

-- +goose Down
ALTER TABLE cves DROP COLUMN IF EXISTS enrichment_attempted_at;
