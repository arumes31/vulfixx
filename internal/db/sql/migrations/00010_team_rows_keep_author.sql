-- +goose Up
-- Team rows (team_id set) also record the user who wrote them, which the web
-- handlers and asset alerts rely on. The old XOR check rejected every team write.
ALTER TABLE assets DROP CONSTRAINT IF EXISTS chk_assets_user_xor_team;
ALTER TABLE assets ADD CONSTRAINT chk_assets_owner CHECK (user_id IS NOT NULL OR team_id IS NOT NULL);
ALTER TABLE user_cve_status DROP CONSTRAINT IF EXISTS chk_user_cve_status_user_xor_team;
ALTER TABLE user_cve_status ADD CONSTRAINT chk_user_cve_status_owner CHECK (user_id IS NOT NULL OR team_id IS NOT NULL);
ALTER TABLE cve_notes DROP CONSTRAINT IF EXISTS chk_cve_notes_user_xor_team;
ALTER TABLE cve_notes ADD CONSTRAINT chk_cve_notes_owner CHECK (user_id IS NOT NULL OR team_id IS NOT NULL);

-- +goose Down
-- Team rows written since Up would violate the XOR check; clear their author first.
UPDATE assets SET user_id = NULL WHERE team_id IS NOT NULL;
UPDATE user_cve_status SET user_id = NULL WHERE team_id IS NOT NULL;
UPDATE cve_notes SET user_id = NULL WHERE team_id IS NOT NULL;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS chk_assets_owner;
ALTER TABLE assets ADD CONSTRAINT chk_assets_user_xor_team CHECK ((user_id IS NULL) <> (team_id IS NULL));
ALTER TABLE user_cve_status DROP CONSTRAINT IF EXISTS chk_user_cve_status_owner;
ALTER TABLE user_cve_status ADD CONSTRAINT chk_user_cve_status_user_xor_team CHECK ((user_id IS NULL) <> (team_id IS NULL));
ALTER TABLE cve_notes DROP CONSTRAINT IF EXISTS chk_cve_notes_owner;
ALTER TABLE cve_notes ADD CONSTRAINT chk_cve_notes_user_xor_team CHECK ((user_id IS NULL) <> (team_id IS NULL));
