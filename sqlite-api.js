'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const https = require('https');
let nodemailer = null;
try {
  nodemailer = require('nodemailer');
} catch {
  nodemailer = null;
}
const {
  TABLE_PK,
  getDb,
  getTableColumns,
  hashPassword,
  verifyPassword,
} = require('./sqlite-db');

const JSON_COLUMNS = new Set([
  'meta',
  'attachment',
  'attachments',
  'schedule',
  'payment_schedule',
  'phases',
  'report_data',
  'user_metadata',
  'app_metadata',
  'identities',
  'tags',
  'assignees',
]);

function getAuthSecret() {
  if (process.env.LOCAL_AUTH_SECRET) return process.env.LOCAL_AUTH_SECRET;
  const secretFile = path.join(__dirname, '.local-auth-secret');
  if (fs.existsSync(secretFile)) {
    const val = fs.readFileSync(secretFile, 'utf8').trim();
    if (val) return val;
  }
  const generated = crypto.randomBytes(32).toString('hex');
  try {
    fs.writeFileSync(secretFile, generated, 'utf8');
  } catch (_) {
    // ignore if read-only
  }
  return generated;
}

const AUTH_SECRET = getAuthSecret();

function base64UrlEncode(input) {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecode(input) {
  return Buffer.from(input, 'base64url').toString('utf8');
}

function signJwt(payload, expiresInSec = 60 * 60 * 24 * 7) {
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const now = Math.floor(Date.now() / 1000);
  const body = base64UrlEncode(JSON.stringify({ ...payload, iat: now, exp: now + expiresInSec }));
  const sig = crypto.createHmac('sha256', AUTH_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto.createHmac('sha256', AUTH_SECRET).update(`${header}.${body}`).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const parsed = JSON.parse(base64UrlDecode(body));
    if (parsed.exp && parsed.exp < Math.floor(Date.now() / 1000)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function readJsonBody(req) {
  return new Promise((resolve) => {
    if (req.body && typeof req.body === 'object') return resolve(req.body);
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 10 * 1024 * 1024) {
        req.destroy();
      }
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(data || '{}'));
      } catch {
        resolve({});
      }
    });
    req.on('error', () => resolve({}));
  });
}

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(payload));
}

function parseJsonField(val) {
  if (typeof val !== 'string') return val;
  const t = val.trim();
  if ((t.startsWith('{') && t.endsWith('}')) || (t.startsWith('[') && t.endsWith(']'))) {
    try {
      return JSON.parse(t);
    } catch {
      return val;
    }
  }
  return val;
}

function formatUserRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    aud: row.aud || 'authenticated',
    role: row.role || 'authenticated',
    email: row.email,
    email_confirmed_at: row.email_confirmed_at,
    phone: row.phone || '',
    confirmed_at: row.confirmed_at,
    last_sign_in_at: row.last_sign_in_at,
    app_metadata: parseJsonField(row.app_metadata) || {},
    user_metadata: parseJsonField(row.user_metadata) || {},
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function serializeDbValue(val) {
  if (val === undefined) return null;
  if (val === null) return null;
  if (typeof val === 'boolean') return val ? 1 : 0;
  if (typeof val === 'object') return JSON.stringify(val);
  return val;
}

function deserializeRow(row) {
  if (!row || typeof row !== 'object') return row;
  const out = {};
  for (const [k, v] of Object.entries(row)) {
    out[k] = JSON_COLUMNS.has(k) ? parseJsonField(v) : v;
  }
  return out;
}

function parseCookies(req) {
  const header = req.headers['cookie'] || '';
  const cookies = {};
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    try {
      cookies[key] = decodeURIComponent(val);
    } catch {
      cookies[key] = val;
    }
  }
  return cookies;
}

function setSessionCookie(req, res, token) {
  const isHttps = req.socket.encrypted || req.headers['x-forwarded-proto'] === 'https';
  const parts = [
    `projecthub_session=${encodeURIComponent(token)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${60 * 60 * 24 * 7}`,
  ];
  if (isHttps) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'projecthub_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
}

const DEFAULT_SUPABASE_URL = 'https://umdccvvyjyuepmzmqqfn.supabase.co';
const DEFAULT_SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InVtZGNjdnZ5anl1ZXBtem1xcWZuIiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODk1MjA5MTEsImV4cCI6MjEwNTA5NjkxMX0.oLe9xzu-JlpfKQ1oFhKnVUux5XxsgRNEz4btnzFmJqU';

const supabaseTokenCache = new Map();
const TOKEN_CACHE_TTL_MS = 30 * 1000;

function verifySupabaseJwt(token) {
  if (!token || typeof token !== 'string' || token === 'cookie-session') return Promise.resolve(null);

  const tokenParts = token.split('.');
  let claims;
  try {
    if (tokenParts.length !== 3) return Promise.resolve(null);
    claims = JSON.parse(Buffer.from(tokenParts[1], 'base64url').toString('utf8'));
  } catch {
    return Promise.resolve(null);
  }
  const now = Math.floor(Date.now() / 1000);
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (
    !claims.sub ||
    !Number.isFinite(Number(claims.exp)) ||
    Number(claims.exp) <= now ||
    !audiences.includes('authenticated') ||
    claims.role !== 'authenticated'
  ) {
    return Promise.resolve(null);
  }

  const cacheKey = crypto.createHash('sha256').update(token).digest('hex');
  const cached = supabaseTokenCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return Promise.resolve(cached.user);
  }
  supabaseTokenCache.delete(cacheKey);

  const supabaseUrl = (process.env.NEXT_PUBLIC_SUPABASE_URL || DEFAULT_SUPABASE_URL).trim();
  const anonKey = (process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY || DEFAULT_SUPABASE_ANON_KEY).trim();

  return new Promise((resolve) => {
    let hostname;
    try {
      hostname = new URL(supabaseUrl).hostname;
    } catch {
      return resolve(null);
    }

    const r = https.request(
      {
        hostname,
        path: '/auth/v1/user',
        method: 'GET',
        headers: {
          Authorization: 'Bearer ' + token,
          apikey: anonKey,
        },
      },
      (res) => {
        let data = '';
        res.on('data', (c) => {
          data += c;
        });
        res.on('end', () => {
          if (res.statusCode === 200) {
            try {
              const user = JSON.parse(data);
              if (!user || user.id !== claims.sub) return resolve(null);
              const remainingMs = Number(claims.exp) * 1000 - Date.now();
              if (remainingMs <= 0) return resolve(null);
              supabaseTokenCache.set(cacheKey, {
                user,
                expiresAt: Date.now() + Math.min(TOKEN_CACHE_TTL_MS, remainingMs)
              });
              return resolve(user);
            } catch {
              return resolve(null);
            }
          }
          resolve(null);
        });
      }
    );
    r.setTimeout(10000, () => r.destroy(new Error('Supabase token verification timed out.')));
    r.on('error', () => resolve(null));
    r.end();
  });
}

async function getAuthenticatedUser(req) {
  const cookies = parseCookies(req);
  const authHeader = req.headers['authorization'] || '';
  const bearer = authHeader.replace(/^Bearer\s+/i, '').trim();

  if (bearer && bearer !== 'cookie-session') {
    const sbUser = await verifySupabaseJwt(bearer);
    if (sbUser && sbUser.id) return sbUser;
  }

  const token = cookies.projecthub_session || '';
  const claims = verifyJwt(token);
  if (!claims || !claims.sub) return null;
  const db = getDb();
  const row = db.prepare('SELECT * FROM "auth_users" WHERE "id" = ?').get(claims.sub);
  return formatUserRow(row);
}

async function getVerifiedSupabaseUser(req) {
  const authHeader = req.headers['authorization'] || '';
  const bearer = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!bearer || bearer === 'cookie-session') return null;
  return verifySupabaseJwt(bearer);
}

function buildWhereClause(filters, validCols) {
  if (!Array.isArray(filters) || !filters.length) {
    return { sql: '', params: [] };
  }
  const clauses = [];
  const params = [];

  for (const f of filters) {
    if (!f || typeof f.column !== 'string' || !validCols.includes(f.column)) {
      const error = new Error('Invalid filter column.');
      error.statusCode = 400;
      throw error;
    }
    const col = `"${f.column}"`;
    switch (f.op) {
      case 'eq':
        if (f.value === null) {
          clauses.push(`${col} IS NULL`);
        } else {
          clauses.push(`${col} = ?`);
          params.push(serializeDbValue(f.value));
        }
        break;
      case 'neq':
        if (f.value === null) {
          clauses.push(`${col} IS NOT NULL`);
        } else {
          clauses.push(`${col} != ?`);
          params.push(serializeDbValue(f.value));
        }
        break;
      case 'ilike': {
        const pattern = String(f.value || '').replace(/\*/g, '%');
        clauses.push(`LOWER(${col}) LIKE LOWER(?)`);
        params.push(pattern);
        break;
      }
      case 'in': {
        const arr = Array.isArray(f.value) ? f.value : [];
        if (!arr.length) {
          clauses.push('1 = 0');
        } else {
          clauses.push(`${col} IN (${arr.map(() => '?').join(', ')})`);
          params.push(...arr.map(serializeDbValue));
        }
        break;
      }
      case 'is':
        if (f.value === null) clauses.push(`${col} IS NULL`);
        else if (f.value === true) clauses.push(`${col} = 1`);
        else if (f.value === false) clauses.push(`${col} = 0`);
        else {
          const error = new Error('Invalid filter value.');
          error.statusCode = 400;
          throw error;
        }
        break;
      default:
        {
          const error = new Error('Unsupported filter operation.');
          error.statusCode = 400;
          throw error;
        }
    }
  }

  return {
    sql: clauses.length ? `WHERE ${clauses.join(' AND ')}` : '',
    params,
  };
}

function buildResetEmailHtml(resetLink) {
  return `
    <div style="font-family: Arial, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 500px; margin: 0 auto; padding: 32px 24px; border: 1px solid #e2e8f0; border-radius: 12px; background: #ffffff;">
      <div style="margin-bottom: 24px; text-align: center;">
        <h2 style="color: #0b5d73; margin: 0 0 8px; font-size: 22px;">Reset Your Password</h2>
        <p style="color: #64748b; font-size: 14px; margin: 0;">Project Hub Security</p>
      </div>
      <p style="color: #334155; font-size: 14px; line-height: 1.6; margin-bottom: 24px;">
        You requested to reset your password. Click the button below to choose a new password. This link is valid for 1 hour.
      </p>
      <div style="text-align: center; margin: 32px 0;">
        <a href="${resetLink}" style="display: inline-block; padding: 12px 32px; background-color: #0b5d73; color: #ffffff; text-decoration: none; font-weight: 600; font-size: 14px; border-radius: 8px;">Reset Password</a>
      </div>
      <p style="color: #64748b; font-size: 12px; line-height: 1.5; margin-bottom: 24px;">
        If the button above does not work, copy and paste this link into your browser:<br>
        <a href="${resetLink}" style="color: #0b5d73; word-break: break-all;">${resetLink}</a>
      </p>
      <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 24px 0;">
      <p style="color: #94a3b8; font-size: 11px; line-height: 1.4; margin: 0;">
        If you didn't request a password reset, you can safely ignore this email. Your account remains secure.
      </p>
    </div>
  `;
}

async function sendResetEmail(to, resetLink) {
  const smtpUser = process.env.GMAIL_USER || process.env.SMTP_FROM || process.env.SMTP_USER || '';
  const smtpPass = (process.env.GMAIL_APP_PASS || process.env.SMTP_PASS || '').replace(/\s+/g, '');
  const html = buildResetEmailHtml(resetLink);

  if (nodemailer && smtpUser && smtpPass) {
    const customHost = process.env.SMTP_HOST;
    const customPort = Number(process.env.SMTP_PORT) || 587;
    const transports = customHost
      ? [{ host: customHost, port: customPort, secure: customPort === 465, auth: { user: smtpUser, pass: smtpPass }, connectionTimeout: 6000, greetingTimeout: 6000, socketTimeout: 6000 }]
      : [
        { host: 'smtp.gmail.com', port: 465, secure: true, auth: { user: smtpUser, pass: smtpPass }, connectionTimeout: 6000, greetingTimeout: 6000, socketTimeout: 6000 },
        { host: 'smtp.gmail.com', port: 587, secure: false, auth: { user: smtpUser, pass: smtpPass }, connectionTimeout: 6000, greetingTimeout: 6000, socketTimeout: 6000 },
      ];

    for (const cfg of transports) {
      try {
        const transporter = nodemailer.createTransport(cfg);
        await transporter.sendMail({
          from: `"Project Hub" <${smtpUser}>`,
          to,
          subject: 'Reset your Project Hub password',
          html,
        });
        return true;
      } catch (err) {
        console.warn(`[sqlite-reset] SMTP (${cfg.host}:${cfg.port}) failed:`, err.message);
      }
    }
  }

  const resendKey = process.env.RESEND_API_KEY;
  if (resendKey) {
    const from = process.env.RESEND_FROM || (smtpUser ? `Project Hub <${smtpUser}>` : 'Project Hub <onboarding@resend.dev>');
    try {
      const resp = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${resendKey}` },
        body: JSON.stringify({ from, to: [to], subject: 'Reset your Project Hub password', html }),
      });
      if (resp.ok) return true;
      console.warn('[sqlite-reset] Resend failed:', resp.status, await resp.text());
    } catch (err) {
      console.warn('[sqlite-reset] Resend error:', err.message);
    }
  }

  const brevoKey = process.env.BREVO_API_KEY;
  const brevoSender = process.env.BREVO_SENDER_EMAIL || smtpUser;
  if (brevoKey && brevoSender) {
    try {
      const resp = await fetch('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'api-key': brevoKey },
        body: JSON.stringify({
          sender: { name: process.env.MAIL_FROM_NAME || 'Project Hub', email: brevoSender },
          to: [{ email: to }],
          subject: 'Reset your Project Hub password',
          htmlContent: html,
        }),
      });
      if (resp.ok) return true;
      console.warn('[sqlite-reset] Brevo failed:', resp.status, await resp.text());
    } catch (err) {
      console.warn('[sqlite-reset] Brevo error:', err.message);
    }
  }

  return false;
}

async function handleAuthRoutes(pathname, req, res) {
  const db = getDb();

  if (pathname === '/api/sqlite/auth/signin' && req.method === 'POST') {
    const body = await readJsonBody(req);
    const identifier = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    if (!identifier || !password) {
      return sendJson(res, 400, { error: { message: 'Email and password are required.' } });
    }

    const userRow = db
      .prepare('SELECT * FROM "auth_users" WHERE LOWER("email") = ?')
      .get(identifier);

    if (!userRow) {
      return sendJson(res, 401, { error: { message: 'Invalid login credentials.' } });
    }

    if (!userRow.local_password_hash) {
      return sendJson(res, 401, {
        error: {
          message:
            'This migrated account has no local password yet. Use "Forgot Password" to set a local password.',
          code: 'needs_password_setup',
        },
      });
    }

    if (!verifyPassword(password, userRow.local_password_hash)) {
      return sendJson(res, 401, { error: { message: 'Invalid login credentials.' } });
    }

    const nowIso = new Date().toISOString();
    db.prepare('UPDATE "auth_users" SET "last_sign_in_at" = ?, "updated_at" = ? WHERE "id" = ?').run(
      nowIso,
      nowIso,
      userRow.id
    );

    const user = formatUserRow(db.prepare('SELECT * FROM "auth_users" WHERE "id" = ?').get(userRow.id));
    const accessToken = signJwt({ sub: user.id, email: user.email, role: user.role });
    setSessionCookie(req, res, accessToken);
    return sendJson(res, 200, {
      data: {
        user,
        session: {
          access_token: 'cookie-session',
          token_type: 'bearer',
          expires_in: 60 * 60 * 24 * 7,
          user,
        },
      },
      error: null,
    });
  }

  if (pathname === '/api/sqlite/auth/signup' && req.method === 'POST') {
    const body = await readJsonBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const meta = (body.options && body.options.data) || body.data || {};

    if (!email || !password) {
      return sendJson(res, 400, { error: { message: 'Email and password are required.' } });
    }

    const existing = db.prepare('SELECT id FROM "auth_users" WHERE LOWER("email") = ?').get(email);
    if (existing) {
      return sendJson(res, 400, { error: { message: 'User already registered.' } });
    }

    const existingCountRow = db.prepare('SELECT COUNT(*) AS n FROM "auth_users"').get();
    const isFirstUser = !existingCountRow || Number(existingCountRow.n) === 0;
    const assignedRole = isFirstUser ? 'PROJECT_MANAGER' : 'TEAM_MEMBER';

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const pwHash = hashPassword(password);
    const fullName = meta.full_name || meta.name || email.split('@')[0];
    const sanitizedMeta = { ...meta };
    delete sanitizedMeta.role;
    const finalMeta = { ...sanitizedMeta, role: assignedRole };

    db.prepare(
      `INSERT INTO "auth_users" ("id", "email", "email_confirmed_at", "confirmed_at", "user_metadata", "app_metadata", "created_at", "updated_at", "local_password_hash")
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(id, email, nowIso, nowIso, JSON.stringify(finalMeta), JSON.stringify({ provider: 'email' }), nowIso, nowIso, pwHash);

    const profileCols = getTableColumns(db, 'profiles');
    if (profileCols.length) {
      const pkCol = profileCols.includes('user_id') ? 'user_id' : 'id';
      db.prepare(
        `INSERT OR IGNORE INTO "profiles" ("${pkCol}", "email", "full_name", "role", "created_at") VALUES (?, ?, ?, ?, ?)`
      ).run(id, email, fullName, finalMeta.role, nowIso);
    }

    const user = formatUserRow(db.prepare('SELECT * FROM "auth_users" WHERE "id" = ?').get(id));
    const accessToken = signJwt({ sub: user.id, email: user.email, role: user.role });
    setSessionCookie(req, res, accessToken);
    return sendJson(res, 200, {
      data: {
        user,
        session: {
          access_token: 'cookie-session',
          token_type: 'bearer',
          expires_in: 60 * 60 * 24 * 7,
          user,
        },
      },
      error: null,
    });
  }

  if (pathname === '/api/sqlite/auth/signout' && req.method === 'POST') {
    clearSessionCookie(res);
    return sendJson(res, 200, { error: null });
  }

  if (pathname === '/api/sqlite/auth/user' && req.method === 'GET') {
    const user = await getAuthenticatedUser(req);
    if (!user) return sendJson(res, 401, { data: { user: null }, error: { message: 'Not authenticated' } });
    return sendJson(res, 200, { data: { user }, error: null });
  }

  if (pathname === '/api/sqlite/auth/user' && req.method === 'PUT') {
    const user = await getAuthenticatedUser(req);
    if (!user) return sendJson(res, 401, { data: { user: null }, error: { message: 'Not authenticated' } });

    const body = await readJsonBody(req);
    const nowIso = new Date().toISOString();

    if (body.password) {
      const pwHash = hashPassword(body.password);
      db.prepare('UPDATE "auth_users" SET "local_password_hash" = ?, "updated_at" = ? WHERE "id" = ?').run(
        pwHash,
        nowIso,
        user.id
      );
    }

    if (body.data && typeof body.data === 'object') {
      const safeData = { ...body.data };
      delete safeData.role;
      const merged = { ...(user.user_metadata || {}), ...safeData };
      db.prepare('UPDATE "auth_users" SET "user_metadata" = ?, "updated_at" = ? WHERE "id" = ?').run(
        JSON.stringify(merged),
        nowIso,
        user.id
      );
    }

    const updated = formatUserRow(db.prepare('SELECT * FROM "auth_users" WHERE "id" = ?').get(user.id));
    return sendJson(res, 200, { data: { user: updated }, error: null });
  }

  if (pathname === '/api/sqlite/auth/reset-password' && req.method === 'POST') {
    const body = await readJsonBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    if (!email) return sendJson(res, 400, { error: { message: 'Email is required.' } });

    const userRow = db.prepare('SELECT * FROM "auth_users" WHERE LOWER("email") = ?').get(email);
    if (!userRow) {
      // Return generic success to avoid email enumeration
      return sendJson(res, 200, { ok: true, message: 'If that account exists, a reset link was generated.' });
    }

    const token = crypto.randomBytes(24).toString('hex');
    const expiresAt = Date.now() + 60 * 60 * 1000;
    db.prepare(
      'INSERT INTO "local_reset_tokens" ("token", "user_id", "email", "expires_at", "used") VALUES (?, ?, ?, ?, 0)'
    ).run(token, userRow.id, userRow.email, expiresAt);

    const origin = process.env.SITE_URL || `http://${req.headers.host || 'localhost:3000'}`;
    const resetUrl = `${origin.replace(/\/+$/, '')}/reset-password.html?token_hash=${token}&type=recovery`;
    const emailSent = await sendResetEmail(userRow.email, resetUrl);
    return sendJson(res, 200, {
      ok: true,
      success: true,
      emailSent,
      method: emailSent ? 'email' : 'manual',
      ...(emailSent ? {} : { resetUrl, resetLink: resetUrl }),
      message: emailSent ? 'Password reset email sent.' : 'Local password reset link generated.',
    });
  }

  if (pathname === '/api/sqlite/auth/complete-reset' && req.method === 'POST') {
    const body = await readJsonBody(req);
    const token = String(body.token || '').trim();
    const password = String(body.password || '');
    if (!token || !password) {
      return sendJson(res, 400, { error: { message: 'Token and new password are required.' } });
    }

    const row = db
      .prepare('SELECT * FROM "local_reset_tokens" WHERE "token" = ? AND "used" = 0')
      .get(token);

    if (!row || row.expires_at < Date.now()) {
      return sendJson(res, 400, { error: { message: 'Reset link is invalid or expired.' } });
    }

    const nowIso = new Date().toISOString();
    const pwHash = hashPassword(password);
    db.prepare('UPDATE "auth_users" SET "local_password_hash" = ?, "updated_at" = ? WHERE "id" = ?').run(
      pwHash,
      nowIso,
      row.user_id
    );
    db.prepare('UPDATE "local_reset_tokens" SET "used" = 1 WHERE "token" = ?').run(token);

    const user = formatUserRow(db.prepare('SELECT * FROM "auth_users" WHERE "id" = ?').get(row.user_id));
    const accessToken = signJwt({ sub: user.id, email: user.email, role: user.role });
    setSessionCookie(req, res, accessToken);
    return sendJson(res, 200, {
      data: {
        user,
        session: {
          access_token: 'cookie-session',
          token_type: 'bearer',
          expires_in: 60 * 60 * 24 * 7,
          user,
        },
      },
      error: null,
    });
  }

  return false;
}

const MANAGER_ONLY_WRITE_TABLES = new Set([
  'projects',
  'payments',
  'team_members',
  'project_shares',
  'milestones',
  'weekly_reports',
  'project_reports',
]);

function getSupabaseProfileRole(userId, token) {
  const supabaseUrl = (process.env.NEXT_PUBLIC_SUPABASE_URL || DEFAULT_SUPABASE_URL).trim();
  const anonKey = (process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY || DEFAULT_SUPABASE_ANON_KEY).trim();
  const endpoint = new URL('/rest/v1/profiles', supabaseUrl);
  endpoint.searchParams.set('select', 'role');
  endpoint.searchParams.set('user_id', `eq.${userId}`);

  return new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname: endpoint.hostname,
        port: endpoint.port || undefined,
        path: endpoint.pathname + endpoint.search,
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token}`,
          apikey: anonKey,
          Accept: 'application/json',
        },
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => {
          data += chunk;
        });
        res.on('end', () => {
          if (res.statusCode !== 200) {
            return reject(new Error(`Supabase profile lookup returned HTTP ${res.statusCode}.`));
          }

          let profiles;
          try {
            profiles = JSON.parse(data);
          } catch {
            return reject(new Error('Supabase profile lookup returned invalid JSON.'));
          }

          const role = String(profiles[0] && profiles[0].role || '').toUpperCase();
          resolve(['ADMIN', 'PROJECT_MANAGER', 'TEAM_MEMBER'].includes(role) ? role : 'TEAM_MEMBER');
        });
      }
    );
    request.setTimeout(10000, () => request.destroy(new Error('Supabase profile lookup timed out.')));
    request.on('error', reject);
    request.end();
  });
}

async function getUserAppRole(db, user, req) {
  const authHeader = req.headers['authorization'] || '';
  const bearer = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (bearer && bearer !== 'cookie-session') {
    const supabaseUser = await verifySupabaseJwt(bearer);
    if (supabaseUser && supabaseUser.id === user.id) {
      return getSupabaseProfileRole(user.id, bearer);
    }
  }

  const row = db.prepare('SELECT "role" FROM "profiles" WHERE "user_id" = ?').get(user.id);
  if (row && row.role) return String(row.role).toUpperCase();
  const countRow = db.prepare('SELECT COUNT(*) AS n FROM "profiles"').get();
  if (!countRow || Number(countRow.n) === 0) return 'PROJECT_MANAGER';
  const raw = (user.user_metadata && user.user_metadata.role) || 'TEAM_MEMBER';
  return String(raw).toUpperCase();
}

function getSupabaseAdminConfig() {
  const supabaseUrl = (process.env.NEXT_PUBLIC_SUPABASE_URL || DEFAULT_SUPABASE_URL).trim();
  const serviceRoleKey = String(process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
  if (!serviceRoleKey) {
    throw Object.assign(new Error('Admin user management is not configured on the server.'), { statusCode: 503 });
  }

  const baseUrl = new URL(supabaseUrl);
  if (baseUrl.protocol !== 'https:') {
    throw Object.assign(new Error('Admin user management requires an HTTPS Supabase URL.'), { statusCode: 503 });
  }
  return { baseUrl, serviceRoleKey };
}

function requestSupabaseAdmin(method, endpoint, payload) {
  const { serviceRoleKey } = getSupabaseAdminConfig();
  const isNewSecretKey = serviceRoleKey.startsWith('sb_secret_');
  const body = payload === undefined ? null : Buffer.from(JSON.stringify(payload));

  return new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname: endpoint.hostname,
        port: endpoint.port || undefined,
        path: endpoint.pathname + endpoint.search,
        method,
        headers: {
          ...(!isNewSecretKey ? { Authorization: `Bearer ${serviceRoleKey}` } : {}),
          apikey: serviceRoleKey,
          Accept: 'application/json',
          ...(body ? {
            'Content-Type': 'application/json',
            'Content-Length': body.length,
            Prefer: 'return=representation',
          } : {}),
        },
      },
      (response) => {
        let responseData = '';
        response.on('data', (chunk) => {
          responseData += chunk;
        });
        response.on('end', () => {
          let data = null;
          if (responseData) {
            try {
              data = JSON.parse(responseData);
            } catch {
              return reject(new Error('Supabase admin API returned invalid JSON.'));
            }
          }
          resolve({ statusCode: response.statusCode || 0, data });
        });
      }
    );
    request.setTimeout(10000, () => request.destroy(new Error('Supabase admin API request timed out.')));
    request.on('error', reject);
    if (body) request.write(body);
    request.end();
  });
}

function profilesEndpoint(filters) {
  const { baseUrl } = getSupabaseAdminConfig();
  const endpoint = new URL('/rest/v1/profiles', baseUrl);
  endpoint.searchParams.set('select', 'user_id,email,full_name,role');
  Object.entries(filters).forEach(([column, value]) => endpoint.searchParams.set(column, value));
  return endpoint;
}

async function findProfileByEmail(email) {
  const response = await requestSupabaseAdmin(
    'GET',
    profilesEndpoint({ email: `eq.${email}`, limit: '2' })
  );
  if (response.statusCode < 200 || response.statusCode >= 300 || !Array.isArray(response.data)) {
    throw new Error(`Supabase profile search returned HTTP ${response.statusCode}.`);
  }
  if (response.data.length > 1) {
    throw Object.assign(new Error('More than one profile uses that email address.'), { statusCode: 409 });
  }
  return response.data[0] || null;
}

async function authorizeManagerOrAdminRequest(req, res) {
  const user = await getVerifiedSupabaseUser(req);
  if (!user) {
    sendJson(res, 401, { data: null, error: { message: 'Sign in with a Project Manager or Admin account.' } });
    return null;
  }

  try {
    const role = await getUserAppRole(getDb(), user, req);
    if (!isManagerOrAdmin(role)) {
      sendJson(res, 403, { data: null, error: { message: 'Project Manager or Admin access is required.' } });
      return null;
    }
  } catch (error) {
    console.error('Could not verify user-management permissions:', error);
    sendJson(res, 502, { data: null, error: { message: 'Could not verify your role permissions.' } });
    return null;
  }
  return user;
}

function validateAccountEmail(value) {
  const email = String(value || '').trim().toLowerCase();
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : null;
}

function recordRoleChangeAttempt(db, actor, target) {
  const result = db.prepare(`
    INSERT INTO "role_change_audit"
      ("actor_user_id", "actor_email", "target_user_id", "target_email", "old_role", "new_role", "status")
    VALUES (?, ?, ?, ?, ?, ?, 'PENDING')
  `).run(actor.id, actor.email || null, target.user_id, target.email, target.role, 'PROJECT_MANAGER');
  return Number(result.lastInsertRowid);
}

function finishRoleChangeAttempt(db, auditId, status, errorMessage = null) {
  db.prepare(`
    UPDATE "role_change_audit"
    SET "status" = ?, "error_message" = ?, "completed_at" = datetime('now')
    WHERE "id" = ?
  `).run(status, errorMessage, auditId);
}

async function handleAdminUserRoutes(pathname, req, res) {
  const isUserRoute = pathname === '/api/admin/users' || pathname === '/api/admin/users/promote';
  const isAuditRoute = pathname === '/api/admin/role-changes';
  if (!isUserRoute && !isAuditRoute) return false;

  const actor = await authorizeManagerOrAdminRequest(req, res);
  if (!actor) return true;

  if (isAuditRoute) {
    if (req.method !== 'GET') {
      sendJson(res, 405, { data: null, error: { message: 'Method not allowed.' } });
      return true;
    }
    const auditRows = getDb().prepare(`
      SELECT "id", "actor_user_id", "actor_email", "target_user_id", "target_email",
             "old_role", "new_role", "status", "error_message", "created_at", "completed_at"
      FROM "role_change_audit"
      ORDER BY "id" DESC
      LIMIT 25
    `).all();
    sendJson(res, 200, { data: auditRows, error: null });
    return true;
  }

  if (pathname === '/api/admin/users' && req.method === 'GET') {
    const email = validateAccountEmail(new URL(req.url, 'http://localhost').searchParams.get('email'));
    if (!email) {
      sendJson(res, 400, { data: null, error: { message: 'Enter a valid account email address.' } });
      return true;
    }
    try {
      const profile = await findProfileByEmail(email);
      if (!profile) {
        sendJson(res, 404, { data: null, error: { message: 'No existing account was found with that email.' } });
        return true;
      }
      sendJson(res, 200, { data: profile, error: null });
    } catch (error) {
      if (error.statusCode) {
        sendJson(res, error.statusCode, { data: null, error: { message: error.message } });
      } else {
        console.error('Admin account lookup failed:', error);
        sendJson(res, 502, { data: null, error: { message: 'Could not look up that account.' } });
      }
    }
    return true;
  }

  if (pathname === '/api/admin/users/promote' && req.method === 'POST') {
    const body = await readJsonBody(req);
    const email = validateAccountEmail(body.email);
    if (!email) {
      sendJson(res, 400, { data: null, error: { message: 'Enter a valid account email address.' } });
      return true;
    }

    let profile;
    try {
      profile = await findProfileByEmail(email);
    } catch (error) {
      if (error.statusCode) {
        sendJson(res, error.statusCode, { data: null, error: { message: error.message } });
      } else {
        console.error('Admin account lookup before promotion failed:', error);
        sendJson(res, 502, { data: null, error: { message: 'Could not verify the account before promotion.' } });
      }
      return true;
    }
    if (!profile) {
      sendJson(res, 404, { data: null, error: { message: 'No existing account was found with that email.' } });
      return true;
    }
    if (profile.user_id === actor.id) {
      sendJson(res, 409, { data: null, error: { message: 'You cannot promote your own account.' } });
      return true;
    }
    if (String(profile.role || '').toUpperCase() === 'PROJECT_MANAGER') {
      sendJson(res, 200, { data: { ...profile, alreadyAssigned: true }, error: null });
      return true;
    }
    if (String(profile.role || '').toUpperCase() !== 'TEAM_MEMBER') {
      sendJson(res, 409, {
        data: null,
        error: { message: 'Only TEAM_MEMBER accounts can be promoted to PROJECT_MANAGER.' },
      });
      return true;
    }

    const db = getDb();
    let auditId;
    try {
      auditId = recordRoleChangeAttempt(db, actor, profile);
    } catch (error) {
      console.error('Could not record the Project Manager promotion attempt:', error);
      sendJson(res, 500, {
        data: null,
        error: { message: 'The promotion was not attempted because its audit record could not be created.' },
      });
      return true;
    }

    let updateResponse;
    try {
      updateResponse = await requestSupabaseAdmin(
        'PATCH',
        profilesEndpoint({
          user_id: `eq.${profile.user_id}`,
          role: 'eq.TEAM_MEMBER',
        }),
        { role: 'PROJECT_MANAGER' }
      );
    } catch (error) {
      console.error('Admin Project Manager promotion failed:', error);
      try {
        finishRoleChangeAttempt(db, auditId, error.statusCode ? 'FAILED' : 'UNKNOWN', error.message);
      } catch (auditError) {
        console.error('Could not finalize the failed role-change audit record:', auditError);
      }
      sendJson(res, 502, {
        data: null,
        error: { message: 'Could not confirm the role update. Verify the account and audit history before retrying.' },
      });
      return true;
    }

    if (updateResponse.statusCode < 200 || updateResponse.statusCode >= 300) {
      const errorMessage = `Supabase profile update returned HTTP ${updateResponse.statusCode}.`;
      try {
        finishRoleChangeAttempt(db, auditId, 'FAILED', errorMessage);
      } catch (error) {
        console.error('Could not finalize the rejected role-change audit record:', error);
      }
      sendJson(res, 502, { data: null, error: { message: 'The role was not changed. Check server configuration and try again.' } });
      return true;
    }

    if (!Array.isArray(updateResponse.data) || updateResponse.data.length !== 1) {
      try {
        finishRoleChangeAttempt(db, auditId, 'FAILED', 'The account role changed before the promotion completed.');
      } catch (error) {
        console.error('Could not finalize the conflicted role-change audit record:', error);
      }
      sendJson(res, 409, {
        data: null,
        error: { message: 'The account role changed before promotion. Look it up again and retry if appropriate.' },
      });
      return true;
    }

    try {
      finishRoleChangeAttempt(db, auditId, 'SUCCESS');
    } catch (error) {
      console.error('The role was changed but its audit record could not be finalized:', error);
      sendJson(res, 500, {
        data: null,
        error: { message: 'The role changed, but the audit record could not be finalized. Verify this account before retrying.' },
      });
      return true;
    }
    sendJson(res, 200, { data: updateResponse.data[0], error: null });
    return true;
  }

  sendJson(res, 405, { data: null, error: { message: 'Method not allowed.' } });
  return true;
}

function isAssignedToProject(db, projectId, user) {
  const membership = db.prepare(`
    SELECT 1
    FROM "team_members"
    WHERE "project_id" = ? AND "supabase_user_id" = ?
    LIMIT 1
  `).get(projectId, user.id);
  return Boolean(membership);
}

async function canShareProjectWithManager(db, user, share, req) {
  const projectId = Number(share && share.project_id);
  const targetUserId = String(share && share.user_id || '').trim();
  if (!Number.isSafeInteger(projectId) || projectId < 1 || !targetUserId) {
    return { allowed: false, message: 'Choose a project and a Project Manager account.' };
  }
  if (!isAssignedToProject(db, projectId, user)) {
    return { allowed: false, message: 'You must be assigned to this project to share it.' };
  }

  const authHeader = req.headers['authorization'] || '';
  const bearer = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!bearer || bearer === 'cookie-session') {
    return { allowed: false, message: 'Sharing requires a Supabase account.' };
  }
  const targetRole = await getSupabaseProfileRole(targetUserId, bearer);
  if (targetRole !== 'PROJECT_MANAGER') {
    return { allowed: false, message: 'The selected account is not a Project Manager.' };
  }
  return { allowed: true };
}

function isManagerOrAdmin(role) {
  return role === 'PROJECT_MANAGER' || role === 'ADMIN';
}

function linkTeamMembersToVerifiedUser(db, user) {
  const email = String(user.email || '').trim().toLowerCase();
  const isEmailVerified = Boolean(user.email_confirmed_at || user.confirmed_at);
  if (!email || !isEmailVerified || !getTableColumns(db, 'team_members').includes('supabase_user_id')) {
    return;
  }

  db.prepare(`
    UPDATE "team_members"
    SET "supabase_user_id" = ?
    WHERE LOWER(TRIM(COALESCE("email", ''))) = ?
      AND "supabase_user_id" IS NULL
  `).run(user.id, email);
}

const RESOURCE_ENDPOINTS = new Map([
  ['/api/projects', 'projects'],
  ['/api/team-members', 'team_members'],
  ['/api/project-shares', 'project_shares'],
  ['/api/tasks', 'tasks'],
  ['/api/task-comments', 'task_comments'],
  ['/api/milestones', 'milestones'],
  ['/api/issues', 'issues'],
  ['/api/diary-logs', 'diary_logs'],
  ['/api/weekly-reports', 'weekly_reports'],
  ['/api/project-reports', 'project_reports'],
  ['/api/payments', 'payments'],
  ['/api/audit-logs', 'audit_logs'],
]);

function getProjectReadScope(table, user, isManager) {
  if (isManager) return { sql: '', params: [] };
  const projectIds = 'SELECT "project_id" FROM "team_members" WHERE "supabase_user_id" = ?';
  if (table === 'projects') {
    return {
      sql: 'EXISTS (SELECT 1 FROM "team_members" AS assigned WHERE assigned."project_id" = "projects"."project_id" AND assigned."supabase_user_id" = ?)',
      params: [user.id],
    };
  }
  if (table === 'team_members') {
    return { sql: `"project_id" IN (${projectIds})`, params: [user.id] };
  }
  return { sql: `"project_id" IN (${projectIds})`, params: [user.id] };
}

function buildScopedWhereClause(filters, validCols, table, user, isManager) {
  const where = buildWhereClause(filters, validCols);
  const scope = getProjectReadScope(table, user, isManager);
  if (!scope.sql) return where;

  return {
    sql: where.sql ? `${where.sql} AND (${scope.sql})` : `WHERE (${scope.sql})`,
    params: [...where.params, ...scope.params],
  };
}

function readResourceQuery(req) {
  const url = new URL(req.url, 'http://localhost');
  const serialized = url.searchParams.get('q');
  if (!serialized) return {};
  try {
    const query = JSON.parse(serialized);
    if (!query || typeof query !== 'object' || Array.isArray(query)) {
      throw new Error('Invalid query options.');
    }
    return query;
  } catch {
    throw new Error('Invalid query options.');
  }
}

async function handleMeRoute(req, res) {
  if (req.method !== 'GET') {
    return sendJson(res, 405, { data: null, error: { message: 'Method not allowed.' } });
  }
  const user = await getVerifiedSupabaseUser(req);
  if (!user) return sendJson(res, 401, { data: null, error: { message: 'Unauthorized.' } });

  const db = getDb();
  linkTeamMembersToVerifiedUser(db, user);
  try {
    const bearer = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    const role = await getSupabaseProfileRole(user.id, bearer);
    return sendJson(res, 200, {
      data: {
        id: user.id,
        email: user.email || null,
        email_confirmed_at: user.email_confirmed_at || user.confirmed_at || null,
        role,
      },
      error: null,
    });
  } catch (error) {
    console.error('Could not verify the Supabase profile role:', error);
    return sendJson(res, 502, { data: null, error: { message: 'Could not verify your profile role.' } });
  }
}

async function handleResourceRoute(table, req, res) {
  const user = await getVerifiedSupabaseUser(req);
  if (!user) return sendJson(res, 401, { data: null, error: { message: 'Unauthorized.' } });

  const httpOperation = {
    GET: 'select',
    POST: 'insert',
    PATCH: 'update',
    DELETE: 'delete',
  }[req.method];
  if (!httpOperation) {
    return sendJson(res, 405, { data: null, error: { message: 'Method not allowed.' } });
  }

  let body;
  try {
    body = httpOperation === 'select' ? readResourceQuery(req) : await readJsonBody(req);
  } catch (error) {
    return sendJson(res, 400, { data: null, error: { message: error.message } });
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return sendJson(res, 400, { data: null, error: { message: 'Invalid request body.' } });
  }
  const operation = httpOperation === 'insert' && body.upsert === true ? 'upsert' : httpOperation;
  if (body.filters !== undefined && !Array.isArray(body.filters)) {
    return sendJson(res, 400, { data: null, error: { message: 'Filters must be an array.' } });
  }
  if (['update', 'delete'].includes(operation) && (!body.filters || body.filters.length === 0)) {
    return sendJson(res, 400, { data: null, error: { message: 'A filter is required for this operation.' } });
  }

  const db = getDb();
  linkTeamMembersToVerifiedUser(db, user);
  const validCols = getTableColumns(db, table);
  if (!validCols.length) {
    return sendJson(res, 400, { data: null, error: { message: `Table ${table} has no columns` } });
  }

  let userRole = 'TEAM_MEMBER';
  try {
    userRole = await getUserAppRole(db, user, req);
  } catch (error) {
    console.error('Could not verify the Supabase profile role:', error);
    return sendJson(res, 502, {
      data: null,
      error: { message: 'Could not verify your profile role. Please try again.' },
    });
  }
  const isManager = isManagerOrAdmin(userRole);

  if (operation !== 'select') {
    const memberShareInsert = table === 'project_shares' && ['insert', 'upsert'].includes(operation);
    const memberDiaryInsert = table === 'diary_logs' && operation === 'insert';
    if (!isManager && !memberShareInsert && !memberDiaryInsert) {
      const message = table === 'diary_logs'
        ? 'Forbidden: Team members may add diary entries but cannot edit or delete them.'
        : MANAGER_ONLY_WRITE_TABLES.has(table)
          ? 'Forbidden: Project Manager or Admin role required.'
          : 'Forbidden: Project Manager or Admin role required.';
      return sendJson(res, 403, { data: null, error: { message } });
    }

    if (memberDiaryInsert && !isManager) {
      const entries = Array.isArray(body.values) ? body.values : [body.values];
      if (!entries.length || entries.some((entry) => !entry || typeof entry !== 'object')) {
        return sendJson(res, 400, { data: null, error: { message: 'A project is required for each diary entry.' } });
      }
      for (const entry of entries) {
        const projectId = Number(entry.project_id);
        if (!Number.isSafeInteger(projectId) || projectId < 1 || !isAssignedToProject(db, projectId, user)) {
          return sendJson(res, 403, { data: null, error: { message: 'You must be assigned to this project to add a diary entry.' } });
        }
      }
    }
    if (memberShareInsert && !isManager) {
      const shares = Array.isArray(body.values) ? body.values : [body.values];
      if (!shares.length || shares.some((share) => !share || typeof share !== 'object')) {
        return sendJson(res, 400, { data: null, error: { message: 'A project and Project Manager are required.' } });
      }
      try {
        for (const share of shares) {
          const result = await canShareProjectWithManager(db, user, share, req);
          if (!result.allowed) {
            return sendJson(res, 403, { data: null, error: { message: result.message } });
          }
        }
      } catch (error) {
        console.error('Could not verify the share target role:', error);
        return sendJson(res, 502, {
          data: null,
          error: { message: 'Could not verify the selected Project Manager. Please try again.' },
        });
      }
    }
  }

  const pkCol = validCols.includes(TABLE_PK[table]) ? TABLE_PK[table] : null;

  try {
    if (operation === 'select') {
      const where = buildScopedWhereClause(body.filters, validCols, table, user, isManager);
      let columns = '*';
      if (typeof body.columns === 'string' && body.columns.trim() !== '' && body.columns.trim() !== '*') {
        const selected = body.columns.split(',').map((column) => column.trim()).filter(Boolean);
        if (!selected.length || selected.some((column) => !validCols.includes(column))) {
          return sendJson(res, 400, { data: null, error: { message: 'Invalid selected columns.' } });
        }
        columns = selected.map((column) => `"${column}"`).join(', ');
      }

      let orderSql = '';
      if (Array.isArray(body.order) && body.order.length) {
        if (body.order.some((item) => !item || !validCols.includes(item.column))) {
          return sendJson(res, 400, { data: null, error: { message: 'Invalid order column.' } });
        }
        const orderParts = body.order.map((item) =>
          `"${item.column}" ${item.ascending === false ? 'DESC' : 'ASC'}`
        );
        if (orderParts.length) orderSql = `ORDER BY ${orderParts.join(', ')}`;
      }

      let limitSql = '';
      if (Array.isArray(body.range) && body.range.length === 2) {
        const from = Math.max(0, Number(body.range[0]) || 0);
        const to = Math.min(Math.max(from, Number(body.range[1]) || from), from + 999);
        limitSql = `LIMIT ${to - from + 1} OFFSET ${from}`;
      } else if (Number.isInteger(body.limit) && body.limit > 0) {
        limitSql = `LIMIT ${Math.min(body.limit, 1000)}`;
      }

      const rows = db
        .prepare(`SELECT ${columns} FROM "${table}" ${where.sql} ${orderSql} ${limitSql}`)
        .all(...where.params)
        .map(deserializeRow);

      if (body.single) {
        if (!rows.length) {
          return sendJson(res, 406, { data: null, error: { message: 'Row not found', code: 'PGRST116' } });
        }
        return sendJson(res, 200, { data: rows[0], error: null });
      }
      if (body.maybeSingle) {
        return sendJson(res, 200, { data: rows[0] || null, error: null });
      }
      return sendJson(res, 200, { data: rows, error: null, count: rows.length });
    }

    if (operation === 'insert' || operation === 'upsert') {
      const rawItems = Array.isArray(body.values) ? body.values : [body.values];
      if (!rawItems.length || rawItems.some((item) => !item || typeof item !== 'object' || Array.isArray(item))) {
        return sendJson(res, 400, { data: null, error: { message: 'At least one valid record is required.' } });
      }
      const insertedRows = [];

      db.exec('BEGIN;');
      try {
        for (const item of rawItems) {
          const record = {};
          for (const [k, v] of Object.entries(item)) {
            if (validCols.includes(k)) record[k] = serializeDbValue(v);
          }
          if (table === 'team_members') {
            delete record.user_id;
            delete record.supabase_user_id;
          }
          if (table === 'projects' && validCols.includes('owner_user_id')) {
            record.owner_user_id = user.id;
          }
          if (table === 'project_shares') record.shared_by = user.id;

          if (validCols.includes('created_by')) {
            record.created_by = user.id;
          }
          if (validCols.includes('updated_by')) {
            record.updated_by = user.id;
          }
          if (table === 'diary_logs') {
            if (validCols.includes('logged_by')) record.logged_by = user.email || user.id;
            if (validCols.includes('author')) record.author = user.email || user.id;
          }
          if (validCols.includes(pkCol) && (record[pkCol] === undefined || record[pkCol] === null)) {
            const maxRow = db.prepare(`SELECT COALESCE(MAX("${pkCol}"), 0) AS m FROM "${table}"`).get();
            record[pkCol] = (Number(maxRow && maxRow.m) || 0) + 1;
          }

          const cols = Object.keys(record);
          if (!cols.length) throw new Error('The record has no valid fields.');
          const quotedCols = cols.map((c) => `"${c}"`).join(', ');
          const placeholders = cols.map(() => '?').join(', ');
          const verb = operation === 'upsert' ? 'INSERT OR REPLACE' : 'INSERT';
          const stmt = db.prepare(`${verb} INTO "${table}" (${quotedCols}) VALUES (${placeholders})`);
          const info = stmt.run(...cols.map((c) => record[c]));

          const lookupVal = record[pkCol] !== undefined ? record[pkCol] : info.lastInsertRowid;
          const fetched = table === 'project_shares' && record.project_id !== undefined && record.user_id
            ? db.prepare('SELECT * FROM "project_shares" WHERE "project_id" = ? AND "user_id" = ?').get(record.project_id, record.user_id)
            : validCols.includes(pkCol)
              ? db.prepare(`SELECT * FROM "${table}" WHERE "${pkCol}" = ?`).get(lookupVal)
              : db.prepare(`SELECT * FROM "${table}" WHERE rowid = ?`).get(info.lastInsertRowid);
          if (fetched) insertedRows.push(deserializeRow(fetched));
        }
        db.exec('COMMIT;');
      } catch (err) {
        db.exec('ROLLBACK;');
        throw err;
      }

      if (body.single) {
        return sendJson(res, 200, { data: insertedRows[0] || null, error: null });
      }
      if (body.maybeSingle) {
        return sendJson(res, 200, { data: insertedRows[0] || null, error: null });
      }
      return sendJson(res, 200, { data: insertedRows, error: null });
    }

    if (operation === 'update') {
      const updates = {};
      for (const [k, v] of Object.entries(body.values || {})) {
        if (validCols.includes(k)) updates[k] = serializeDbValue(v);
      }
      if (table === 'team_members') {
        delete updates.user_id;
        delete updates.supabase_user_id;
      }
      if (validCols.includes('updated_by')) {
        updates.updated_by = user.id;
      }
      if (validCols.includes('updated_at') && updates.updated_at === undefined) {
        updates.updated_at = new Date().toISOString();
      }

      const updateCols = Object.keys(updates);
      if (!updateCols.length) {
        return sendJson(res, 200, { data: [], error: null });
      }

      const where = buildWhereClause(body.filters, validCols);
      const matchingBefore = db
        .prepare(`SELECT rowid AS "__rowid" FROM "${table}" ${where.sql}`)
        .all(...where.params)
        .map((r) => Number(r.__rowid));

      if (matchingBefore.length) {
        const setSql = updateCols.map((c) => `"${c}" = ?`).join(', ');
        db.prepare(`UPDATE "${table}" SET ${setSql} ${where.sql}`).run(
          ...updateCols.map((c) => updates[c]),
          ...where.params
        );
      }

      const updatedRows = matchingBefore.length
        ? db
          .prepare(`SELECT * FROM "${table}" WHERE rowid IN (${matchingBefore.map(() => '?').join(', ')})`)
          .all(...matchingBefore)
          .map(deserializeRow)
        : [];

      if (body.single) {
        return sendJson(res, 200, { data: updatedRows[0] || null, error: null });
      }
      if (body.maybeSingle) {
        return sendJson(res, 200, { data: updatedRows[0] || null, error: null });
      }
      return sendJson(res, 200, { data: updatedRows, error: null });
    }

    if (operation === 'delete') {
      const where = buildWhereClause(body.filters, validCols);
      const deletedRows = db
        .prepare(`SELECT * FROM "${table}" ${where.sql}`)
        .all(...where.params)
        .map(deserializeRow);

      db.prepare(`DELETE FROM "${table}" ${where.sql}`).run(...where.params);

      if (body.single) {
        return sendJson(res, 200, { data: deletedRows[0] || null, error: null });
      }
      if (body.maybeSingle) {
        return sendJson(res, 200, { data: deletedRows[0] || null, error: null });
      }
      return sendJson(res, 200, { data: deletedRows, error: null });
    }

    return sendJson(res, 400, { data: null, error: { message: `Unsupported operation: ${operation}` } });
  } catch (err) {
    if (err.statusCode === 400) {
      return sendJson(res, 400, { data: null, error: { message: err.message } });
    }
    console.error('[sqlite-api]', err);
    return sendJson(res, 500, { data: null, error: { message: 'Database request failed.' } });
  }
}

function projectMemberIdentity(member) {
  const email = String(member.email || '').trim().toLowerCase();
  if (email) return `email:${email}`;
  const name = String(member.name || '').trim().toLowerCase();
  const phone = String(member.phone || '').trim().toLowerCase();
  return `name:${name}|phone:${phone}`;
}

function normalizeProjectMembers(value) {
  let items = value;
  if (items == null) return [];
  if (typeof items === 'string') {
    try {
      items = JSON.parse(items);
    } catch {
      throw Object.assign(new Error('Team Members must be a list.'), { statusCode: 400 });
    }
  }
  if (!Array.isArray(items) || items.length > 500) {
    throw Object.assign(new Error('Team Members must be a list of no more than 500 people.'), { statusCode: 400 });
  }

  const identities = new Set();
  return items.map((item) => {
    let member = item;
    if (typeof member === 'string') {
      const text = member.trim();
      if (text.startsWith('{')) {
        try {
          member = JSON.parse(text);
        } catch {
          throw Object.assign(new Error('A Team Member entry is invalid.'), { statusCode: 400 });
        }
      } else {
        member = { name: text };
      }
    }
    if (!member || typeof member !== 'object' || Array.isArray(member)) {
      throw Object.assign(new Error('A Team Member entry is invalid.'), { statusCode: 400 });
    }

    const readField = (field) => {
      const fieldValue = member[field];
      if (fieldValue == null) return '';
      if (typeof fieldValue !== 'string' && typeof fieldValue !== 'number') {
        throw Object.assign(new Error(`Team Member ${field} must be text.`), { statusCode: 400 });
      }
      return String(fieldValue).trim();
    };
    const normalized = {
      name: readField('name'),
      email: readField('email'),
      role: readField('role'),
      phone: readField('phone'),
    };
    if (!normalized.name) {
      throw Object.assign(new Error('Every Team Member needs a name.'), { statusCode: 400 });
    }
    const identity = projectMemberIdentity(normalized);
    if (identities.has(identity)) {
      throw Object.assign(new Error(`${normalized.name} is listed more than once.`), { statusCode: 400 });
    }
    identities.add(identity);
    return normalized;
  });
}

function syncProjectMembersInTransaction(db, projectId, members) {
  const columns = getTableColumns(db, 'team_members');
  if (!['team_member_id', 'project_id', 'name'].every((column) => columns.includes(column))) {
    throw Object.assign(new Error('The Team Members table is missing required columns.'), { statusCode: 500 });
  }

  const existingRows = db.prepare(
    'SELECT rowid AS "__rowid", * FROM "team_members" WHERE "project_id" = ?'
  ).all(projectId);
  const desiredByIdentity = new Map(members.map((member) => [projectMemberIdentity(member), member]));
  const matched = new Set();
  const maxRow = db.prepare('SELECT COALESCE(MAX("team_member_id"), 0) AS max_id FROM "team_members"').get();
  let nextId = (Number(maxRow && maxRow.max_id) || 0) + 1;

  const writeMember = (member, rowId, existingId) => {
    const values = {
      name: member.name,
      email: member.email || null,
      role: member.role || null,
      phone: member.phone || null,
    };
    if (existingId == null) values.team_member_id = nextId++;
    const writableColumns = Object.keys(values).filter((column) => columns.includes(column));
    if (rowId == null) {
      values.project_id = projectId;
      const insertColumns = Object.keys(values).filter((column) => columns.includes(column));
      const placeholders = insertColumns.map(() => '?').join(', ');
      db.prepare(
        `INSERT INTO "team_members" (${insertColumns.map((column) => `"${column}"`).join(', ')}) VALUES (${placeholders})`
      ).run(...insertColumns.map((column) => values[column]));
      return;
    }
    const setSql = writableColumns.map((column) => `"${column}" = ?`).join(', ');
    db.prepare(`UPDATE "team_members" SET ${setSql} WHERE rowid = ?`)
      .run(...writableColumns.map((column) => values[column]), rowId);
  };

  for (const row of existingRows) {
    const identity = projectMemberIdentity(row);
    const desired = desiredByIdentity.get(identity);
    if (desired && !matched.has(identity)) {
      writeMember(desired, row.__rowid, row.team_member_id);
      matched.add(identity);
    } else {
      db.prepare('DELETE FROM "team_members" WHERE rowid = ?').run(row.__rowid);
    }
  }

  for (const member of members) {
    const identity = projectMemberIdentity(member);
    if (!matched.has(identity)) writeMember(member, null, null);
  }
}

async function handleProjectWithMembersRoute(req, res) {
  if (!['POST', 'PATCH'].includes(req.method)) {
    return sendJson(res, 405, { data: null, error: { message: 'Method not allowed.' } });
  }

  const user = await getVerifiedSupabaseUser(req);
  if (!user) return sendJson(res, 401, { data: null, error: { message: 'Unauthorized.' } });

  const db = getDb();
  let userRole;
  try {
    userRole = await getUserAppRole(db, user, req);
  } catch (error) {
    console.error('Could not verify the Supabase profile role:', error);
    return sendJson(res, 502, {
      data: null,
      error: { message: 'Could not verify your profile role. Please try again.' },
    });
  }
  if (!isManagerOrAdmin(userRole)) {
    return sendJson(res, 403, { data: null, error: { message: 'Project Manager or Admin role required.' } });
  }

  let body;
  try {
    body = await readJsonBody(req);
    if (!body || typeof body !== 'object' || Array.isArray(body) || body.upsert === true) {
      throw Object.assign(new Error('Invalid project save request.'), { statusCode: 400 });
    }
    if (body.filters !== undefined && !Array.isArray(body.filters)) {
      throw Object.assign(new Error('Filters must be an array.'), { statusCode: 400 });
    }
    const values = Array.isArray(body.values) ? body.values : [body.values];
    if (values.length !== 1 || !values[0] || typeof values[0] !== 'object' || Array.isArray(values[0])) {
      throw Object.assign(new Error('Exactly one project is required.'), { statusCode: 400 });
    }
    const projectValues = values[0];
    if (!Object.prototype.hasOwnProperty.call(projectValues, 'team_members')) {
      throw Object.assign(new Error('Team Member assignments are required for this save.'), { statusCode: 400 });
    }

    const projectColumns = getTableColumns(db, 'projects');
    const memberColumns = getTableColumns(db, 'team_members');
    if (!['project_id', 'project_name', 'team_members'].every((column) => projectColumns.includes(column))) {
      throw Object.assign(new Error('The Projects table is missing required columns.'), { statusCode: 500 });
    }
    if (!['team_member_id', 'project_id', 'name'].every((column) => memberColumns.includes(column))) {
      throw Object.assign(new Error('The Team Members table is missing required columns.'), { statusCode: 500 });
    }

    const members = normalizeProjectMembers(projectValues.team_members);
    const projectRecord = {};
    for (const [column, value] of Object.entries(projectValues)) {
      if (projectColumns.includes(column) && column !== 'project_id' && column !== 'owner_user_id') {
        projectRecord[column] = serializeDbValue(value);
      }
    }
    if (projectColumns.includes('owner_user_id') && req.method === 'POST') {
      projectRecord.owner_user_id = user.id;
    }
    if (typeof projectValues.project_name !== 'string' || !projectValues.project_name.trim()) {
      throw Object.assign(new Error('A project name is required.'), { statusCode: 400 });
    }

    let projectId = null;
    if (req.method === 'PATCH') {
      const filter = Array.isArray(body.filters) && body.filters.length === 1 ? body.filters[0] : null;
      if (!filter || filter.column !== 'project_id' || filter.op !== 'eq') {
        throw Object.assign(new Error('Update exactly one project by project_id.'), { statusCode: 400 });
      }
      projectId = Number(filter.value);
      if (!Number.isSafeInteger(projectId) || projectId < 1) {
        throw Object.assign(new Error('Invalid project ID.'), { statusCode: 400 });
      }
    } else if (Array.isArray(body.filters) && body.filters.length > 0) {
      throw Object.assign(new Error('Project creation cannot include filters.'), { statusCode: 400 });
    }

    let transactionOpen = false;
    try {
      db.exec('BEGIN IMMEDIATE;');
      transactionOpen = true;
      linkTeamMembersToVerifiedUser(db, user);

      if (req.method === 'POST') {
        const maxProject = db.prepare('SELECT COALESCE(MAX("project_id"), 0) AS max_id FROM "projects"').get();
        projectId = (Number(maxProject && maxProject.max_id) || 0) + 1;
        projectRecord.project_id = projectId;
        const insertColumns = Object.keys(projectRecord);
        db.prepare(
          `INSERT INTO "projects" (${insertColumns.map((column) => `"${column}"`).join(', ')}) VALUES (${insertColumns.map(() => '?').join(', ')})`
        ).run(...insertColumns.map((column) => projectRecord[column]));
      } else {
        const existingProject = db.prepare('SELECT 1 FROM "projects" WHERE "project_id" = ?').get(projectId);
        if (!existingProject) {
          throw Object.assign(new Error('Project not found.'), { statusCode: 404 });
        }
        const updateColumns = Object.keys(projectRecord);
        const setSql = updateColumns.map((column) => `"${column}" = ?`).join(', ');
        db.prepare(`UPDATE "projects" SET ${setSql} WHERE "project_id" = ?`)
          .run(...updateColumns.map((column) => projectRecord[column]), projectId);
      }

      syncProjectMembersInTransaction(db, projectId, members);
      const savedProject = db.prepare('SELECT * FROM "projects" WHERE "project_id" = ?').get(projectId);
      db.exec('COMMIT;');
      transactionOpen = false;

      const data = deserializeRow(savedProject);
      return sendJson(res, 200, {
        data: body.single || body.maybeSingle ? data : [data],
        error: null,
      });
    } catch (error) {
      if (transactionOpen) {
        try {
          db.exec('ROLLBACK;');
        } catch (rollbackError) {
          console.error('Could not roll back project/member transaction:', rollbackError);
        }
      }
      throw error;
    }
  } catch (error) {
    if (error.statusCode) {
      return sendJson(res, error.statusCode, { data: null, error: { message: error.message } });
    }
    console.error('Atomic project/member save failed:', error);
    return sendJson(res, 500, {
      data: null,
      error: { message: 'Project and Team Member changes could not be saved.' },
    });
  }
}

async function handleSqliteRequest(pathname, req, res) {
  if (pathname.startsWith('/api/sqlite/auth/')) {
    const handled = await handleAuthRoutes(pathname, req, res);
    if (handled !== false) return true;
  }

  const adminUserRoute = await handleAdminUserRoutes(pathname, req, res);
  if (adminUserRoute !== false) return true;

  if (pathname === '/api/me') {
    await handleMeRoute(req, res);
    return true;
  }

  if (pathname === '/api/projects/with-members') {
    await handleProjectWithMembersRoute(req, res);
    return true;
  }

  if (pathname === '/api/projects/mine') {
    if (req.method !== 'GET') {
      sendJson(res, 405, { data: null, error: { message: 'Method not allowed.' } });
      return true;
    }
    await handleResourceRoute('projects', req, res);
    return true;
  }

  const table = RESOURCE_ENDPOINTS.get(pathname);
  if (table) {
    if (table === 'projects' && req.method === 'GET') {
      sendJson(res, 404, { data: null, error: { message: 'Use /api/projects/mine.' } });
      return true;
    }
    await handleResourceRoute(table, req, res);
    return true;
  }

  return false;
}

module.exports = {
  handleSqliteRequest,
  getAuthenticatedUser,
  getVerifiedSupabaseUser,
};
