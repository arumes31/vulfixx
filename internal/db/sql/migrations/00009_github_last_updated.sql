-- +goose Up
-- Lets the GitHub buzz sync rotate through recent CVEs in capped runs instead
-- of scanning all of them in one pass that outlasts its schedule.
ALTER TABLE cves ADD COLUMN IF NOT EXISTS github_last_updated TIMESTAMPTZ;

-- +goose Down
ALTER TABLE cves DROP COLUMN IF EXISTS github_last_updated;
