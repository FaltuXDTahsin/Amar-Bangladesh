-- GitCloud v2.4 (Round 003) hardening migration.
--
-- 1. upload_sessions.status — atomic completion claim.
--    completeUploadCore is a multi-step process (verify chunks -> reserve
--    quota -> GitHub commit -> insert file -> detach chunks -> delete session).
--    Without an explicit state, two concurrent completes both pass every
--    check-then-act window: duplicate files rows, double-counted quota, and a
--    detached chunk index that no longer matches what was committed. The
--    status column lets completion claim the session atomically
--    (`UPDATE ... SET status='completing' WHERE id=? AND status='open'`);
--    the loser of the race matches zero rows and gets a structured 409.
--    putChunkCore refuses chunks for sessions that are not 'open', closing the
--    "chunk mutated while completion was reading" race.
ALTER TABLE upload_sessions ADD COLUMN status TEXT NOT NULL DEFAULT 'open';

-- Expired-session GC (createUploadSession opportunistically deletes expired
-- rows; this index keeps that sweep cheap).
CREATE INDEX IF NOT EXISTS idx_uploads_expires ON upload_sessions(expires_at);

-- 2. D1-backed brute-force limiter for share password attempts.
--    POST /s/:token/access verifies a PBKDF2 password with no lockout when the
--    optional Workers rate-limiting bindings (AUTH_RATE/SHARE_RATE) are not
--    configured — which is the shipped default. This table gives every
--    deployment a real, DB-backed per-share + per-IP attempt window that does
--    not depend on any optional binding: after PW_ATTEMPT_LIMIT failed
--    attempts within PW_WINDOW_SEC the endpoint answers 429 until the window
--    expires. A successful password deletes the row (window reset).
CREATE TABLE IF NOT EXISTS share_pw_attempts (
  share_id     TEXT NOT NULL,                -- shares.id
  ip           TEXT NOT NULL,                -- request IP (cf-connecting-ip)
  window_start INTEGER NOT NULL,             -- epoch seconds of window start
  attempts     INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (share_id, ip)
);
CREATE INDEX IF NOT EXISTS idx_pw_attempts_window ON share_pw_attempts(window_start);
