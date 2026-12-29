-- GitCloud D1 initial schema. All timestamps are INTEGER epoch seconds.

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  github_id     INTEGER,                      -- OAuth identity (unique when set)
  username      TEXT NOT NULL,
  display_name  TEXT,
  email         TEXT,
  avatar_url    TEXT,
  github_token  TEXT,                         -- AES-256-GCM ciphertext (base64url) at rest
  quota_bytes   INTEGER NOT NULL,
  used_bytes    INTEGER NOT NULL DEFAULT 0,
  is_admin      INTEGER NOT NULL DEFAULT 0,
  approved      INTEGER NOT NULL DEFAULT 0,   -- invite/admin gate: must be 1 to log in
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_github_id ON users(github_id) WHERE github_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username);

CREATE TABLE IF NOT EXISTS sessions (
  id            TEXT PRIMARY KEY,             -- opaque session id (cookie 'sid')
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf          TEXT NOT NULL,
  ip            TEXT,
  user_agent    TEXT,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS repositories (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  full_name     TEXT,                         -- owner/repo for github provider
  provider      TEXT NOT NULL DEFAULT 'github',
  github_repo_id TEXT,
  branch        TEXT NOT NULL DEFAULT 'main',
  description   TEXT,
  storage_root  TEXT,
  enabled       INTEGER NOT NULL DEFAULT 1,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  UNIQUE(user_id, name)
);
CREATE INDEX IF NOT EXISTS idx_repos_user ON repositories(user_id, created_at);

CREATE TABLE IF NOT EXISTS folders (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  repo_id       INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  parent_id     INTEGER REFERENCES folders(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  path          TEXT NOT NULL,                -- full /a/b/c path
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  UNIQUE(repo_id, parent_id, name)
);
CREATE INDEX IF NOT EXISTS idx_folders_repo_parent ON folders(repo_id, parent_id);
CREATE INDEX IF NOT EXISTS idx_folders_path ON folders(repo_id, path);

CREATE TABLE IF NOT EXISTS files (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  repo_id       INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  folder_id     INTEGER REFERENCES folders(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  path          TEXT NOT NULL,                -- equals name (contract parity)
  mime_type     TEXT,
  size_bytes    INTEGER NOT NULL,
  sha256        TEXT,
  storage_path  TEXT NOT NULL,                -- GitHub tree path prefix, e.g. files/<uploadId>
  commit_sha    TEXT,
  upload_status TEXT NOT NULL DEFAULT 'complete',
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_repo_folder ON files(repo_id, folder_id);
CREATE INDEX IF NOT EXISTS idx_files_user ON files(user_id);
CREATE INDEX IF NOT EXISTS idx_files_folder ON files(folder_id);

CREATE TABLE IF NOT EXISTS upload_sessions (
  id            TEXT PRIMARY KEY,             -- uploadId (opaque hex)
  user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  repo_id       INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  folder_id     INTEGER REFERENCES folders(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  size          INTEGER NOT NULL,
  mime_type     TEXT,
  chunk_size    INTEGER NOT NULL,
  chunks_total  INTEGER NOT NULL,
  sha256        TEXT,
  storage_path  TEXT NOT NULL,                -- files/<uploadId>
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_uploads_user ON upload_sessions(user_id);

-- Chunk blobs live in GitHub (Git Data API). This table is the chunk index:
-- which blob sha belongs to which file, in which order.
CREATE TABLE IF NOT EXISTS upload_chunks (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  upload_id     TEXT REFERENCES upload_sessions(id) ON DELETE CASCADE, -- NULL after completion (chunk then owned by file_id)
  file_id       INTEGER REFERENCES files(id) ON DELETE CASCADE,
  idx           INTEGER NOT NULL,
  blob_sha      TEXT NOT NULL,
  size          INTEGER NOT NULL,
  sha256        TEXT                     -- per-chunk digest (integrity, memory-safe)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_chunks_upload_idx ON upload_chunks(upload_id, idx);
CREATE INDEX IF NOT EXISTS idx_chunks_upload ON upload_chunks(upload_id, idx);
CREATE INDEX IF NOT EXISTS idx_chunks_file ON upload_chunks(file_id, idx);

CREATE TABLE IF NOT EXISTS shares (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  token         TEXT NOT NULL UNIQUE,         -- 24-byte base64url
  owner_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  file_id       INTEGER REFERENCES files(id) ON DELETE CASCADE,
  folder_id     INTEGER REFERENCES folders(id) ON DELETE CASCADE,
  kind          TEXT NOT NULL DEFAULT 'file', -- file | folder
  permission    TEXT NOT NULL DEFAULT 'viewer', -- viewer | downloader | editor
  password_hash TEXT,                          -- pbkdf2$iter$salt$hash
  max_uses      INTEGER,                      -- null = unlimited
  use_count     INTEGER NOT NULL DEFAULT 0,
  expires_at    INTEGER,                      -- epoch seconds; null = never
  revoked       INTEGER NOT NULL DEFAULT 0,
  note          TEXT,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_shares_owner ON shares(owner_id, created_at);
CREATE INDEX IF NOT EXISTS idx_shares_token ON shares(token);

CREATE TABLE IF NOT EXISTS audit_log (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
  action        TEXT NOT NULL,
  target        TEXT,
  ip            TEXT,
  detail        TEXT,
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);

CREATE TABLE IF NOT EXISTS invites (
  code          TEXT PRIMARY KEY,             -- opaque invite code
  created_by    INTEGER REFERENCES users(id) ON DELETE SET NULL,
  max_uses      INTEGER NOT NULL DEFAULT 1,
  use_count     INTEGER NOT NULL DEFAULT 0,
  note          TEXT,
  created_at    INTEGER NOT NULL,
  disabled      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_invites_created ON invites(created_at);
