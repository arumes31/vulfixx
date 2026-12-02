-- +goose Up
-- Emails are now stored lowercased and looked up with lower(email). Lowercase
-- existing rows where that cannot collide with another account; colliding rows
-- keep their case and still sign in through the lower(email) lookup.
UPDATE users u
SET email = lower(u.email)
WHERE u.email <> lower(u.email)
  AND NOT EXISTS (
      SELECT 1 FROM users o
      WHERE o.id <> u.id AND lower(o.email) = lower(u.email)
  );

-- A case-insensitive duplicate must not fail startup: fall back to a plain
-- index for the lookups and leave the duplicates for an operator to merge.
-- +goose StatementBegin
DO $$
BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_key ON users (lower(email));
EXCEPTION WHEN unique_violation THEN
    RAISE NOTICE 'users_email_lower_key not created: some emails differ only by case; merge those accounts and create the index manually';
    CREATE INDEX IF NOT EXISTS users_email_lower_idx ON users (lower(email));
END
$$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX IF EXISTS users_email_lower_idx;
DROP INDEX IF EXISTS users_email_lower_key;
