// Node.js 22 runtime adapter for GitCloud (Cloudflare Worker + D1 + ASSETS).
// Runs src/worker.js directly using built-in node:http and node:sqlite.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import worker from './src/worker.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const MIGRATIONS_DIR = path.join(__dirname, 'migrations');

// Load .env and .dev.vars without overriding existing process.env entries.
function loadEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return;
  const content = fs.readFileSync(filePath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

loadEnvFile(path.join(__dirname, '.env'));
loadEnvFile(path.join(__dirname, '.dev.vars'));

// Normalize SQLite bind params to match Cloudflare D1 semantics.
function normalizeArg(v) {
  if (v === undefined) return null;
  if (typeof v === 'boolean') return v ? 1 : 0;
  return v;
}

// Create a D1-compatible database binding backed by node:sqlite DatabaseSync.
function createD1Adapter() {
  const configuredPath = process.env.SQLITE_DB_PATH;
  let dbPath = configuredPath || path.join(__dirname, '.data', 'gitcloud.sqlite');
  let db;
  if (dbPath === ':memory:') {
    db = new DatabaseSync(':memory:');
  } else {
    try {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
      db = new DatabaseSync(dbPath);
    } catch (e) {
      console.warn('[gitcloud] Falling back to in-memory SQLite:', e.message);
      dbPath = ':memory:';
      db = new DatabaseSync(':memory:');
    }
  }

  db.exec('PRAGMA foreign_keys = ON;');
  if (dbPath !== ':memory:') {
    try { db.exec('PRAGMA journal_mode = WAL;'); } catch { /* ignore */ }
  }

  // Idempotently apply SQL migrations from ./migrations.
  db.exec(`
    CREATE TABLE IF NOT EXISTS _migrations (
      name TEXT PRIMARY KEY,
      applied_at INTEGER NOT NULL
    );
  `);
  if (fs.existsSync(MIGRATIONS_DIR)) {
    const files = fs.readdirSync(MIGRATIONS_DIR).filter(f => f.endsWith('.sql')).sort();
    const checkStmt = db.prepare('SELECT 1 FROM _migrations WHERE name = ?');
    const markStmt = db.prepare('INSERT INTO _migrations(name, applied_at) VALUES (?, ?)');
    for (const file of files) {
      if (checkStmt.get(file)) continue;
      const sql = fs.readFileSync(path.join(MIGRATIONS_DIR, file), 'utf8');
      db.exec('BEGIN;');
      try {
        db.exec(sql);
        markStmt.run(file, Math.floor(Date.now() / 1000));
        db.exec('COMMIT;');
        console.log(`[gitcloud] Applied migration ${file}`);
      } catch (e) {
        db.exec('ROLLBACK;');
        throw new Error(`Migration ${file} failed: ${e.message}`);
      }
    }
  }

  function makeStatement(sql, args = []) {
    const bound = args.map(normalizeArg);
    const execRun = () => {
      const stmt = db.prepare(sql);
      const info = stmt.run(...bound);
      return {
        success: true,
        results: [],
        meta: {
          changes: Number(info.changes ?? 0),
          last_row_id: Number(info.lastInsertRowid ?? 0),
        },
      };
    };
    const execAll = () => {
      const stmt = db.prepare(sql);
      const rows = stmt.all(...bound).map(r => ({ ...r }));
      return {
        success: true,
        results: rows,
        meta: { changes: 0, last_row_id: 0 },
      };
    };
    return {
      _sql: sql,
      _args: bound,
      bind(...nextArgs) {
        return makeStatement(sql, nextArgs);
      },
      async first(colName) {
        const stmt = db.prepare(sql);
        const row = stmt.get(...bound);
        if (!row) return null;
        if (colName !== undefined) return row[colName] ?? null;
        return { ...row };
      },
      async all() {
        return execAll();
      },
      async run() {
        return execRun();
      },
      async raw() {
        const stmt = db.prepare(sql);
        return stmt.all(...bound).map(r => Object.values(r));
      },
      _execSync() {
        const isQuery = /^\s*(SELECT|PRAGMA|WITH|EXPLAIN)\b/i.test(sql);
        return isQuery ? execAll() : execRun();
      },
    };
  }

  return {
    prepare(sql) {
      return makeStatement(sql);
    },
    async batch(statements) {
      const results = [];
      db.exec('BEGIN;');
      try {
        for (const s of statements) {
          results.push(s._execSync());
        }
        db.exec('COMMIT;');
        return results;
      } catch (e) {
        db.exec('ROLLBACK;');
        throw e;
      }
    },
    async exec(sql) {
      db.exec(sql);
      return { count: 1, duration: 0 };
    },
    _close() {
      db.close();
    },
  };
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.map': 'application/json; charset=utf-8',
};

const STATIC_SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; form-action 'self'",
};

function createAssetsAdapter(publicDir) {
  const resolvedRoot = path.resolve(publicDir);

  function serveFile(filePath, status = 200) {
    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    const data = fs.readFileSync(filePath);
    const headers = new Headers(STATIC_SECURITY_HEADERS);
    headers.set('Content-Type', contentType);
    headers.set('Content-Length', String(data.byteLength));
    return new Response(data, { status, headers });
  }

  return {
    async fetch(request) {
      const url = new URL(request.url);
      let relPath;
      try {
        relPath = decodeURIComponent(url.pathname);
      } catch {
        return new Response('Bad Request', { status: 400 });
      }
      if (relPath.includes('\0')) {
        return new Response('Bad Request', { status: 400 });
      }

      const candidate = path.resolve(resolvedRoot, '.' + relPath);
      if (candidate !== resolvedRoot && !candidate.startsWith(resolvedRoot + path.sep)) {
        return new Response('Forbidden', { status: 403 });
      }

      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return serveFile(candidate, 200);
      }

      // Single-page-application fallback (matches wrangler.jsonc assets.not_found_handling).
      const indexHtml = path.join(resolvedRoot, 'index.html');
      if (fs.existsSync(indexHtml)) {
        return serveFile(indexHtml, 200);
      }
      return new Response('Not Found', { status: 404 });
    },
  };
}

const DB = createD1Adapter();
const ASSETS = createAssetsAdapter(PUBLIC_DIR);

// Build the Worker env object from process.env + D1/ASSETS bindings.
const env = {
  ...process.env,
  DB,
  ASSETS,
};

const ctx = {
  waitUntil(promise) {
    Promise.resolve(promise).catch(err => console.error('[gitcloud] waitUntil error:', err));
  },
  passThroughOnException() {},
};

function buildRequestUrl(req) {
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  const proto = forwardedProto || (req.socket && req.socket.encrypted ? 'https' : 'http');
  const forwardedHost = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
  const host = forwardedHost || req.headers.host || 'localhost:3000';
  return `${proto}://${host}${req.url || '/'}`;
}

function toWebRequest(req) {
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue;
    if (Array.isArray(v)) {
      for (const item of v) headers.append(k, item);
    } else {
      headers.set(k, v);
    }
  }
  if (!headers.has('cf-connecting-ip')) {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    const remote = fwd || (req.socket && req.socket.remoteAddress) || '0.0.0.0';
    headers.set('cf-connecting-ip', remote);
  }

  const method = (req.method || 'GET').toUpperCase();
  const hasBody = method !== 'GET' && method !== 'HEAD';
  const init = { method, headers };
  if (hasBody) {
    init.body = Readable.toWeb(req);
    init.duplex = 'half';
  }
  return new Request(buildRequestUrl(req), init);
}

async function sendWebResponse(webRes, res) {
  const headersOut = {};
  for (const [k, v] of webRes.headers.entries()) {
    if (k.toLowerCase() === 'set-cookie') continue;
    // Allow embedding inside AI Studio preview iframe while keeping other security headers.
    if (k.toLowerCase() === 'x-frame-options') continue;
    if (k.toLowerCase() === 'content-security-policy') {
      headersOut[k] = v.replace(/frame-ancestors\s+'none'\s*;?\s*/gi, '').trim();
      continue;
    }
    headersOut[k] = v;
  }
  const cookies = typeof webRes.headers.getSetCookie === 'function'
    ? webRes.headers.getSetCookie()
    : [];
  if (cookies.length > 0) {
    headersOut['set-cookie'] = cookies;
  }

  res.writeHead(webRes.status, webRes.statusText || undefined, headersOut);

  if (!webRes.body || res.req.method === 'HEAD') {
    res.end();
    return;
  }

  const nodeStream = Readable.fromWeb(webRes.body);
  nodeStream.on('error', (err) => {
    console.error('[gitcloud] response stream error:', err);
    if (!res.headersSent) res.writeHead(500);
    res.end();
  });
  nodeStream.pipe(res);
}

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';

const server = http.createServer(async (req, res) => {
  try {
    const webReq = toWebRequest(req);
    const webRes = await worker.fetch(webReq, env, ctx);
    await sendWebResponse(webRes, res);
  } catch (err) {
    console.error('[gitcloud] server error:', err && err.stack || err);
    if (!res.headersSent) {
      res.writeHead(500, { 'content-type': 'application/json; charset=utf-8' });
    }
    res.end(JSON.stringify({ error: 'internal_error' }));
  }
});

server.listen(PORT, HOST, () => {
  console.log(`[gitcloud] listening on http://${HOST}:${PORT}`);
  const missing = ['GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET', 'SHARE_TOKEN_SECRET', 'SESSION_SECRET']
    .filter(k => !String(process.env[k] || '').trim());
  if (missing.length > 0) {
    console.warn(`[gitcloud] OAuth/encryption vars unset: ${missing.join(', ')}`);
  }
  if (process.env.APP_URL) {
    try {
      const origin = new URL(String(process.env.APP_URL).trim()).origin;
      console.log(`[gitcloud] OAuth callback URL: ${origin}/auth/github/callback`);
    } catch { /* ignore invalid APP_URL */ }
  }
});

function shutdown() {
  server.close(() => {
    try { DB._close(); } catch { /* ignore */ }
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
