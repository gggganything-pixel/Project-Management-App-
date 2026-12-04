'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';

const BLOCKED = new Set([
  'node_modules', '.vercel', '.git', 'supabase', 'project managment app', 'app',
  'server.key', 'server.cert',
  'package.json', 'package-lock.json', 'vercel.json',
  'install-autostart.bat', 'fix-firewall.bat', 'setup-lan-dns.bat',
  'start-server.bat', 'stop-server.bat'
]);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.webp': 'image/webp',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8'
};

function loadEnv() {
  const env = {};
  const file = path.join(ROOT, '.env.local');
  if (!fs.existsSync(file)) return env;
  const content = fs.readFileSync(file, 'utf8');
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let value = trimmed.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    env[key] = value;
    if (!process.env[key]) {
      process.env[key] = value;
    }
  }
  return env;
}

const ENV = loadEnv();


const rateMap = new Map();
const RATE_WINDOW_MS = 60 * 1000;  // 1 minute
const RATE_MAX_HITS = 30;          // max 30 sensitive API requests per minute per IP
const STATIC_MAX_HITS = 1000;      // generous allowance for static assets & public-config

function rateLimitCheck(key, maxHits) {
  const limit = maxHits || RATE_MAX_HITS;
  const now = Date.now();
  let record = rateMap.get(key);
  if (!record || now - record.start > RATE_WINDOW_MS) {
    record = { start: now, count: 1 };
    rateMap.set(key, record);
    return true;
  }
  record.count++;
  return record.count <= limit;
}

setInterval(() => {
  const cutoff = Date.now() - RATE_WINDOW_MS;
  for (const [key, record] of rateMap) {
    if (record.start < cutoff) rateMap.delete(key);
  }
}, 5 * 60 * 1000).unref();

// ─── Verify Supabase JWT via /auth/v1/user ───────────────────────────────────
async function verifyAuth(req) {
  const authHeader = req.headers['authorization'] || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!token || !ENV.NEXT_PUBLIC_SUPABASE_URL || !ENV.NEXT_PUBLIC_SUPABASE_ANON_KEY) return null;

  return new Promise((resolve) => {
    let hostname;
    try {
      hostname = new URL(ENV.NEXT_PUBLIC_SUPABASE_URL).hostname;
    } catch {
      return resolve(null);
    }
    const r = https.request({
      hostname,
      path: '/auth/v1/user',
      method: 'GET',
      headers: {
        'Authorization': 'Bearer ' + token,
        'apikey': ENV.NEXT_PUBLIC_SUPABASE_ANON_KEY
      }
    }, (res) => {
      let data = '';
      res.on('data', c => { data += c; });
      res.on('end', () => {
        if (res.statusCode === 200) {
          try { resolve(JSON.parse(data)); } catch { resolve(null); }
        } else {
          resolve(null);
        }
      });
    });
    r.on('error', () => resolve(null));
    r.end();
  });
}

function securityHeaders() {
  const csp = [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "form-action 'self' https://*.supabase.co",
    "script-src 'self' 'unsafe-inline' blob:",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' data: https://fonts.gstatic.com",
    "img-src 'self' data: blob: https://*.googleusercontent.com https://*.supabase.co",
    "connect-src 'self' https://*.supabase.co wss://*.supabase.co",
    "frame-src 'self' https://*.supabase.co",
    "worker-src 'self' blob:"
  ].join('; ');

  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': csp,
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Origin-Agent-Cluster': '?1'
  };
}

function applyHeaders(res, extra) {
  const headers = Object.assign(securityHeaders(), extra || {});
  for (const [key, value] of Object.entries(headers)) {
    res.setHeader(key, value);
  }
}

function servePublicConfig(res) {
  const supabaseUrl = ENV.NEXT_PUBLIC_SUPABASE_URL;
  const anonKey = ENV.NEXT_PUBLIC_SUPABASE_ANON_KEY;

  applyHeaders(res, {
    'Content-Type': 'application/javascript; charset=utf-8',
    'Cache-Control': 'no-store'
  });

  if (!supabaseUrl || !anonKey) {
    res.statusCode = 503;
    res.end('console.error("Supabase public configuration is missing.");');
    return;
  }

  const payload = JSON.stringify({ supabaseUrl, supabaseAnonKey: anonKey });
  res.statusCode = 200;
  res.end(
    `window.__PROJECT_HUB_CONFIG__ = Object.assign({}, window.__PROJECT_HUB_CONFIG__ || {}, ${payload});`
  );
}

function send404(res) {
  applyHeaders(res, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.statusCode = 404;
  res.end('<h1>404 - Not Found</h1>');
}

function isHidden(name) {
  return name.startsWith('.') || name.startsWith('.env') || name === '.env.local';
}

function resolveFile(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch (err) {
    return null;
  }

  if (decoded.indexOf('\0') !== -1) return null;

  const rel = decoded.replace(/^\/+/, '');
  const segments = rel.split('/').filter(Boolean);

  for (const segment of segments) {
    if (segment === '..' || isHidden(segment) || BLOCKED.has(segment)) return null;
  }

  let base = path.join(ROOT, ...segments);
  if (!base.startsWith(ROOT)) return null;

  if (fs.existsSync(base) && fs.statSync(base).isDirectory()) {
    base = path.join(base, 'index.html');
  }

  if (!fs.existsSync(base) && fs.existsSync(base + '.html')) {
    base += '.html';
  }

  if (!fs.existsSync(base)) return null;
  if (fs.statSync(base).isDirectory()) return null;

  return base;
}

// ─── HTTP Server ────────────────────────────────────────────────────────────
const server = http.createServer(handler);

async function handler(req, res) {
  const { pathname } = new URL(req.url, 'http://localhost');
  const clientIp = req.socket.remoteAddress || 'unknown';
  const isSensitiveApi = pathname === '/api/send-invite' || pathname === '/api/forgot-password';

  if (!rateLimitCheck((isSensitiveApi ? 'api:' : 'static:') + clientIp, isSensitiveApi ? RATE_MAX_HITS : STATIC_MAX_HITS)) {
    applyHeaders(res, {
      'Content-Type': isSensitiveApi ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8',
      'Retry-After': '60',
      'Cache-Control': 'no-store'
    });
    res.statusCode = 429;
    res.end(isSensitiveApi ? JSON.stringify({ error: 'Too Many Requests. Please wait a minute.' }) : 'Too Many Requests');
    return;
  }

  if (pathname === '/api/public-config') {
    servePublicConfig(res);
    return;
  }

  if (pathname === '/api/forgot-password') {
    applyHeaders(res, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    });
    try {
      delete require.cache[require.resolve('./api/forgot-password')];
      const forgotHandler = require('./api/forgot-password');
      await forgotHandler(req, res);
    } catch (err) {
      console.error('[/api/forgot-password]', err);
      res.statusCode = 500;
      res.end(JSON.stringify({ error: 'Server error' }));
    }
    return;
  }

  if (pathname === '/api/send-invite') {
    applyHeaders(res, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    });
    const user = await verifyAuth(req);
    if (!user) {
      res.statusCode = 401;
      res.end(JSON.stringify({ success: false, error: 'Unauthorized' }));
      return;
    }
    try {
      delete require.cache[require.resolve('./api/send-invite')];
      const inviteHandler = require('./api/send-invite');
      await inviteHandler(req, res);
    } catch (err) {
      console.error('[/api/send-invite]', err);
      res.statusCode = 500;
      res.end(JSON.stringify({ error: 'Server error' }));
    }
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    applyHeaders(res, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.statusCode = 405;
    res.end('Method Not Allowed');
    return;
  }

  const file = resolveFile(pathname);
  if (!file) {
    send404(res);
    return;
  }

  const ext = path.extname(file).toLowerCase();
  const type = MIME[ext] || 'application/octet-stream';
  const isCode = ['.html', '.js', '.css'].includes(ext);
  const cache = isCode
    ? 'no-store, no-cache, must-revalidate, max-age=0'
    : 'public, max-age=3600';

  const extraHeaders = {
    'Content-Type': type,
    'Cache-Control': cache
  };
  if (isCode) {
    extraHeaders['Pragma'] = 'no-cache';
    extraHeaders['Expires'] = '0';
  }

  applyHeaders(res, extraHeaders);

  if (req.method === 'HEAD') {
    res.statusCode = 200;
    res.end();
    return;
  }

  const stream = fs.createReadStream(file);
  stream.on('error', () => {
    res.statusCode = 500;
    res.end('Internal Server Error');
  });
  res.statusCode = 200;
  stream.pipe(res);
}

server.listen(PORT, HOST, () => {
  console.log('');
  console.log('============================================================');
  console.log('  Project Hub is running (HTTP)');
  console.log('');
  console.log('  Local:   http://localhost:' + PORT);
  console.log('  Network: http://172.16.9.102:' + PORT);
  console.log('');
  console.log('  Press Ctrl+C to stop.');
  console.log('============================================================');
  console.log('');
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error('Port ' + PORT + ' is already in use. Stop the other server or set PORT to another value.');
    process.exit(1);
  }
  throw err;
});