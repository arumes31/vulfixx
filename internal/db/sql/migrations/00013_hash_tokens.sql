-- +goose Up
-- Emailed tokens are stored as SHA-256 only. Links that were already sent keep working.
UPDATE users SET email_verify_token = encode(sha256(convert_to(email_verify_token, 'UTF8')), 'hex') WHERE email_verify_token <> '';
UPDATE email_change_requests SET
    old_email_token = encode(sha256(convert_to(old_email_token, 'UTF8')), 'hex'),
    new_email_token = encode(sha256(convert_to(new_email_token, 'UTF8')), 'hex');

-- Feed tokens and invite codes are shown again in the interface: the hash is for the lookup,
-- and the application encrypts the value itself at its next start. It also adds the hash of values
-- that are encrypted already (after Down and Up).
ALTER TABLE users ADD COLUMN rss_feed_token_hash TEXT UNIQUE;
UPDATE users SET rss_feed_token_hash = encode(sha256(convert_to(rss_feed_token, 'UTF8')), 'hex') WHERE rss_feed_token <> '' AND rss_feed_token NOT LIKE 'enc:v1:%';
ALTER TABLE teams ADD COLUMN invite_code_hash TEXT UNIQUE;
UPDATE teams SET invite_code_hash = encode(sha256(convert_to(invite_code, 'UTF8')), 'hex') WHERE invite_code NOT LIKE 'enc:v1:%';
ALTER TABLE teams ALTER COLUMN invite_code TYPE TEXT; -- an encrypted code is longer than 50 characters

-- +goose Down
-- A hash cannot be turned back: links that are still open have to be requested again. Encrypted
-- feed tokens and invite codes stay encrypted: they work again after the next Up.
UPDATE users SET email_verify_token = NULL;
DELETE FROM email_change_requests;
ALTER TABLE users DROP COLUMN rss_feed_token_hash;
ALTER TABLE teams DROP COLUMN invite_code_hash;
