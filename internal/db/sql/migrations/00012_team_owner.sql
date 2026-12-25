-- +goose Up
-- Only owners see the invite code and can remove members. Teams whose last owner deleted
-- their account have none, so their longest-standing member becomes the owner.
UPDATE team_members m SET role = 'owner'
WHERE NOT EXISTS (SELECT 1 FROM team_members o WHERE o.team_id = m.team_id AND o.role = 'owner')
  AND m.user_id = (SELECT f.user_id FROM team_members f WHERE f.team_id = m.team_id ORDER BY f.joined_at, f.user_id LIMIT 1);

-- +goose Down
-- Nothing to undo: which owners were promoted here is not recorded.
SELECT 1;
