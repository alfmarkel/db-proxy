/**
 * ProEdge DB Proxy
 * Authenticated PostgreSQL proxy — allows Claude and internal tooling
 * to run read and write queries against lead-sync-db via HTTP.
 *
 * Endpoints:
 *   POST /query       — full read/write access (SELECT, INSERT, UPDATE, DELETE)
 *   POST /read        — read-only (SELECT only, enforced server-side)
 *   GET  /health      — returns 200 OK with DB connectivity check
 *
 * Auth:
 *   All requests must include header:  x-proxy-auth: <DB_PROXY_AUTH_KEY>
 *
 * ENV vars required:
 *   LEAD_SYNC_DB_URL      — PostgreSQL connection string
 *   DB_PROXY_AUTH_KEY     — Secret key for authenticating requests
 *   PORT                  — (set automatically by Render)
 */

const express = require('express');
const { Pool } = require('pg');

const app = express();
app.use(express.json());

// ── Database pool ────────────────────────────────────────────────────────────

const pool = new Pool({
  connectionString: process.env.LEAD_SYNC_DB_URL,
  ssl: { rejectUnauthorized: false },
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000,
});

pool.on('error', (err) => {
  console.error('Unexpected DB pool error:', err.message);
});

// ── Auth middleware ──────────────────────────────────────────────────────────

function requireAuth(req, res, next) {
  const authKey = process.env.DB_PROXY_AUTH_KEY;

  if (!authKey) {
    console.error('DB_PROXY_AUTH_KEY env var not set — refusing all requests');
    return res.status(500).json({ error: 'Proxy misconfigured — auth key missing' });
  }

  const provided = req.headers['x-proxy-auth'];

  if (!provided || provided !== authKey) {
    console.warn('Unauthorized request from', req.ip);
    return res.status(401).json({ error: 'Unauthorized' });
  }

  next();
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function isSelectOnly(sql) {
  // Strip comments and leading whitespace, check first keyword
  const cleaned = sql.replace(/--[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '').trim();
  return /^SELECT\s/i.test(cleaned);
}

function sanitizeParams(params) {
  // params must be an array or undefined
  if (params === undefined || params === null) return [];
  if (!Array.isArray(params)) throw new Error('params must be an array');
  return params;
}

// ── POST /query — full read/write ────────────────────────────────────────────

app.post('/query', requireAuth, async (req, res) => {
  const { sql, params } = req.body;

  if (!sql || typeof sql !== 'string') {
    return res.status(400).json({ error: 'sql (string) is required' });
  }

  let sanitized;
  try {
    sanitized = sanitizeParams(params);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  const start = Date.now();
  console.log('[/query]', sql.slice(0, 120).replace(/\s+/g, ' '));

  try {
    const result = await pool.query(sql, sanitized);
    const duration = Date.now() - start;

    return res.json({
      rows: result.rows,
      rowCount: result.rowCount,
      command: result.command,
      duration_ms: duration,
    });
  } catch (err) {
    console.error('[/query] error:', err.message);
    return res.status(400).json({ error: err.message });
  }
});

// ── POST /read — SELECT only ─────────────────────────────────────────────────

app.post('/read', requireAuth, async (req, res) => {
  const { sql, params } = req.body;

  if (!sql || typeof sql !== 'string') {
    return res.status(400).json({ error: 'sql (string) is required' });
  }

  if (!isSelectOnly(sql)) {
    return res.status(403).json({ error: 'Only SELECT queries are allowed on /read' });
  }

  let sanitized;
  try {
    sanitized = sanitizeParams(params);
  } catch (e) {
    return res.status(400).json({ error: e.message });
  }

  const start = Date.now();
  console.log('[/read]', sql.slice(0, 120).replace(/\s+/g, ' '));

  try {
    const result = await pool.query(sql, sanitized);
    const duration = Date.now() - start;

    return res.json({
      rows: result.rows,
      rowCount: result.rowCount,
      duration_ms: duration,
    });
  } catch (err) {
    console.error('[/read] error:', err.message);
    return res.status(400).json({ error: err.message });
  }
});

// ── GET /health ──────────────────────────────────────────────────────────────

app.get('/health', async (req, res) => {
  try {
    const result = await pool.query('SELECT NOW() AS db_time');
    return res.json({
      status: 'ok',
      db_time: result.rows[0].db_time,
    });
  } catch (err) {
    return res.status(500).json({ status: 'error', error: err.message });
  }
});

// ── Start ────────────────────────────────────────────────────────────────────

const PORT = process.env.PORT || 3001;

app.listen(PORT, () => {
  console.log(`DB Proxy listening on port ${PORT}`);
  console.log('Auth key configured:', !!process.env.DB_PROXY_AUTH_KEY);
  console.log('DB URL configured:  ', !!process.env.LEAD_SYNC_DB_URL);
});
