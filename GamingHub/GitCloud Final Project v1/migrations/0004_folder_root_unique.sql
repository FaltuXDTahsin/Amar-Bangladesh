-- Enforce unique folder names at the repository root (parent_id IS NULL).
-- SQLite treats NULL values as distinct in UNIQUE(repo_id, parent_id, name),
-- which previously allowed duplicate root folders sharing the same /name path.
CREATE UNIQUE INDEX IF NOT EXISTS idx_folders_root_name ON folders(repo_id, name) WHERE parent_id IS NULL;
