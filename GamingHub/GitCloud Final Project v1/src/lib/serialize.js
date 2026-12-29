// Row → API serialization (camelCase). Keeps the frontend contract stable.

export function serializeRepo(r, usage = { bytes: 0, onDiskBytes: 0, fileCount: 0 }) {
  return {
    id: r.id,
    name: r.name,
    fullName: r.full_name,
    provider: r.provider,
    branch: r.branch,
    description: r.description,
    storageRoot: r.storage_root,
    enabled: !!r.enabled,
    githubRepoId: r.github_repo_id,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    usage: {
      bytes: usage.bytes,
      onDiskBytes: usage.onDiskBytes, // GitHub-stored bytes (no local disk); equals bytes
      fileCount: usage.fileCount,
    },
  };
}

export function serializeFolder(f) {
  return {
    id: f.id,
    name: f.name,
    path: f.path,
    parentId: f.parent_id,
    repoId: f.repo_id,
    createdAt: f.created_at,
    updatedAt: f.updated_at,
  };
}

export function serializeFile(f) {
  return {
    id: f.id,
    name: f.name,
    path: f.path,
    folderId: f.folder_id,
    repoId: f.repo_id,
    mimeType: f.mime_type,
    size: f.size_bytes,
    sha256: f.sha256,
    status: f.upload_status,
    createdAt: f.created_at,
    updatedAt: f.updated_at,
  };
}

export function serializeShare(s, { owner = false } = {}) {
  return {
    id: s.id,
    token: s.token,
    kind: s.kind,
    permission: s.permission,
    fileId: s.file_id,
    folderId: s.folder_id,
    expiresAt: s.expires_at,
    revoked: !!s.revoked,
    maxUses: s.max_uses,
    useCount: s.use_count,
    hasPassword: !!s.password_hash,
    // Round 004 audit (R4-3): the note is the OWNER's private reference
    // ("for your reference" in the SPA). It was previously included in every
    // share serialization, so any recipient could read it via GET
    // /api/share/:token (the landing page's "Open" link exposes that JSON).
    // Recipient-facing responses omit it; owner endpoints opt in.
    ...(owner ? { note: s.note } : {}),
    createdAt: s.created_at,
  };
}

export function rowFile(f) {
  return { id: f.id, name: f.name, size: f.size_bytes, mimeType: f.mime_type, createdAt: f.created_at };
}

export function rowFolder(f) {
  // Recipient-facing folder row (share list/meta only): id + name. The
  // owner's repo-internal `path` and `parentId` are not recipient data and
  // were previously serialized to anonymous share recipients (Round 005
  // data-minimization fix). Owner folder endpoints use serializeFolder().
  return { id: f.id, name: f.name };
}
