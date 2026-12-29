-- GitCloud v2.1: editor uploads into shared folders.
-- An anonymous share recipient uploads into the owner's folder; the resulting
-- upload session is attributed to the owning user (quota holder) and stamped
-- with the share token it belongs to, so the public chunk endpoints can verify
-- that a session was created through the share it is addressed with.

ALTER TABLE upload_sessions ADD COLUMN share_token TEXT;
CREATE INDEX IF NOT EXISTS idx_uploads_share ON upload_sessions(share_token);
