import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const ROOT = import.meta.dirname;

function loadEnvLocal() {
  const envPath = path.join(ROOT, '.env.local');
  if (!fs.existsSync(envPath)) return;
  for (const line of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!process.env[key]) process.env[key] = val;
  }
}

loadEnvLocal();

const SUPABASE_URL = (process.env.NEXT_PUBLIC_SUPABASE_URL || 'https://umdccvvyjyuepmzmqqfn.supabase.co').replace(/\/+$/, '');
const SERVICE_KEY = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();

if (!SERVICE_KEY) {
  console.error('ERROR: SUPABASE_SERVICE_ROLE_KEY is missing.');
  console.error('Set it in PowerShell before running:');
  console.error('  $env:SUPABASE_SERVICE_ROLE_KEY="your-service-role-key"');
  console.error('  node export-to-sqlite.mjs');
  process.exit(1);
}

const TABLES = [
  'profiles',
  'projects',
  'project_shares',
  'team_members',
  'tasks',
  'task_comments',
  'milestones',
  'issues',
  'diary_logs',
  'weekly_reports',
  'project_reports',
  'payments',
  'audit_logs',
  'password_reset_requests',
];

const isJwt = SERVICE_KEY.startsWith('eyJ');
const headers = {
  apikey: SERVICE_KEY,
  ...(isJwt ? { Authorization: `Bearer ${SERVICE_KEY}` } : {}),
  'Content-Type': 'application/json',
};

async function fetchAllRows(table) {
  const rows = [];
  const pageSize = 1000;
  let offset = 0;

  while (true) {
    const res = await fetch(`${SUPABASE_URL}/rest/v1/${table}?select=*`, {
      headers: {
        ...headers,
        Range: `${offset}-${offset + pageSize - 1}`,
        Prefer: 'count=exact',
      },
    });

    if (res.status === 404) {
      return { missing: true, rows: [] };
    }
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`Failed to fetch ${table} (${res.status}): ${text}`);
    }

    const batch = await res.json();
    rows.push(...batch);
    if (batch.length < pageSize) break;
    offset += pageSize;
  }

  return { missing: false, rows };
}

async function fetchAuthUsers() {
  const users = [];
  let page = 1;
  const perPage = 1000;

  while (true) {
    const res = await fetch(`${SUPABASE_URL}/auth/v1/admin/users?page=${page}&per_page=${perPage}`, {
      headers,
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`Failed to fetch auth.users (${res.status}): ${text}`);
    }
    const data = await res.json();
    const batch = Array.isArray(data.users) ? data.users : [];
    users.push(...batch);
    if (batch.length < perPage) break;
    page += 1;
  }

  return users;
}

function toSqliteValue(val) {
  if (val === null || val === undefined) return null;
  if (typeof val === 'boolean') return val ? 1 : 0;
  if (typeof val === 'object') return JSON.stringify(val);
  return val;
}

function inferSqliteType(values) {
  for (const v of values) {
    if (v === null || v === undefined) continue;
    if (typeof v === 'boolean') return 'INTEGER';
    if (typeof v === 'number') return Number.isInteger(v) ? 'INTEGER' : 'REAL';
    return 'TEXT';
  }
  return 'TEXT';
}

function writeRowsToSqlite(db, tableName, rows) {
  if (!rows.length) return;

  const colSet = new Set();
  for (const row of rows) {
    for (const key of Object.keys(row)) colSet.add(key);
  }
  const cols = [...colSet];

  const colDefs = cols.map((col) => {
    const type = inferSqliteType(rows.map((r) => r[col]));
    const pk = col === 'id' ? ' PRIMARY KEY' : '';
    return `"${col}" ${type}${pk}`;
  });

  db.exec(`DROP TABLE IF EXISTS "${tableName}";`);
  db.exec(`CREATE TABLE "${tableName}" (${colDefs.join(', ')});`);

  const placeholders = cols.map(() => '?').join(', ');
  const quotedCols = cols.map((c) => `"${c}"`).join(', ');
  const insert = db.prepare(`INSERT INTO "${tableName}" (${quotedCols}) VALUES (${placeholders});`);

  db.exec('BEGIN;');
  try {
    for (const row of rows) {
      insert.run(...cols.map((c) => toSqliteValue(row[c])));
    }
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }
}

async function main() {
  console.log(`Exporting from ${SUPABASE_URL} ...`);
  const exported = { exportedAt: new Date().toISOString(), tables: {}, auth_users: [] };

  for (const table of TABLES) {
    const { missing, rows } = await fetchAllRows(table);
    if (missing) {
      console.log(`  - ${table}: (not found, skipped)`);
      continue;
    }
    exported.tables[table] = rows;
    console.log(`  - ${table}: ${rows.length} rows`);
  }

  try {
    exported.auth_users = await fetchAuthUsers();
    console.log(`  - auth_users: ${exported.auth_users.length} users`);
  } catch (err) {
    console.warn(`  ! auth_users skipped: ${err.message}`);
  }

  const jsonPath = path.join(ROOT, 'supabase-export.json');
  fs.writeFileSync(jsonPath, JSON.stringify(exported, null, 2), 'utf8');
  console.log(`\nSaved JSON backup: ${jsonPath}`);

  const dbPath = path.join(ROOT, 'projecthub.db');
  if (fs.existsSync(dbPath)) fs.unlinkSync(dbPath);

  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');

  for (const [table, rows] of Object.entries(exported.tables)) {
    writeRowsToSqlite(db, table, rows);
  }
  if (exported.auth_users.length) {
    writeRowsToSqlite(db, 'auth_users', exported.auth_users);
  }

  db.close();
  console.log(`Saved SQLite database: ${dbPath}`);
}

main().catch((err) => {
  console.error('\nExport failed:', err.message);
  process.exit(1);
});
