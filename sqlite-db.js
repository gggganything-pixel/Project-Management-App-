'use strict';

const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const DB_PATH = process.env.SQLITE_DB_PATH
  ? path.resolve(process.env.SQLITE_DB_PATH)
  : path.join(__dirname, 'projecthub.db');

let _db = null;

const TABLE_PK = {
  profiles: 'user_id',
  projects: 'project_id',
  project_shares: 'project_id',
  team_members: 'team_member_id',
  tasks: 'task_id',
  task_comments: 'id',
  milestones: 'milestone_id',
  issues: 'issue_id',
  diary_logs: 'diary_id',
  weekly_reports: 'weekly_report_id',
  project_reports: 'id',
  payments: 'payment_id',
  audit_logs: 'id',
  password_reset_requests: 'id',
  auth_users: 'id',
};

const ALLOWED_TABLES = new Set(Object.keys(TABLE_PK));

function getDb() {
  if (_db) return _db;
  _db = new DatabaseSync(DB_PATH);
  _db.exec('PRAGMA journal_mode = WAL;');
  _db.exec('PRAGMA busy_timeout = 5000;');
  ensureSchema(_db);
  return _db;
}

function getTableColumns(db, table) {
  if (!ALLOWED_TABLES.has(table)) return [];
  return db.prepare(`PRAGMA table_info("${table}")`).all().map((c) => c.name);
}

function ensureColumn(db, table, colName, colDef) {
  const cols = getTableColumns(db, table);
  if (cols.length && !cols.includes(colName)) {
    db.exec(`ALTER TABLE "${table}" ADD COLUMN "${colName}" ${colDef};`);
  }
}

function ensureUniqueIntegerIdentifier(db, table, column, fallbackColumn) {
  const columns = getTableColumns(db, table);
  if (!columns.includes(column)) return;

  const sourceColumn = fallbackColumn && columns.includes(fallbackColumn) ? fallbackColumn : 'rowid';
  const rows = db.prepare(
    `SELECT rowid AS "__rowid", "${column}" AS "__identifier", "${sourceColumn}" AS "__fallback" FROM "${table}" ORDER BY rowid`
  ).all();
  const keyOf = (value) => value == null || String(value).trim() === '' ? null : String(value);
  const reserved = new Set(rows.map((row) => keyOf(row.__identifier)).filter(Boolean));
  const used = new Set();
  let nextId = 1;

  for (const row of rows) {
    for (const value of [row.__identifier, row.__fallback]) {
      const numericValue = Number(value);
      if (Number.isSafeInteger(numericValue) && numericValue >= nextId) nextId = numericValue + 1;
    }

    const currentKey = keyOf(row.__identifier);
    if (currentKey && !used.has(currentKey)) {
      used.add(currentKey);
      continue;
    }

    const fallbackKey = keyOf(row.__fallback);
    let identifier = row.__fallback;
    if (!fallbackKey || reserved.has(fallbackKey) || used.has(fallbackKey)) {
      while (reserved.has(String(nextId)) || used.has(String(nextId))) nextId += 1;
      identifier = nextId++;
    }

    db.prepare(`UPDATE "${table}" SET "${column}" = ? WHERE rowid = ?`).run(identifier, row.__rowid);
    used.add(String(identifier));
  }

  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS "idx_${table}_${column}_unique" ON "${table}"("${column}");`);
}

function ensureSchema(db) {
  // Ensure auth_users exists and has local_password_hash for local logins
  db.exec(`
    CREATE TABLE IF NOT EXISTS "auth_users" (
      "id" TEXT PRIMARY KEY,
      "aud" TEXT DEFAULT 'authenticated',
      "role" TEXT DEFAULT 'authenticated',
      "email" TEXT UNIQUE,
      "email_confirmed_at" TEXT,
      "phone" TEXT,
      "confirmed_at" TEXT,
      "last_sign_in_at" TEXT,
      "app_metadata" TEXT DEFAULT '{}',
      "user_metadata" TEXT DEFAULT '{}',
      "identities" TEXT DEFAULT '[]',
      "created_at" TEXT,
      "updated_at" TEXT,
      "is_anonymous" INTEGER DEFAULT 0,
      "recovery_sent_at" TEXT,
      "local_password_hash" TEXT
    );
  `);
  ensureColumn(db, 'auth_users', 'local_password_hash', 'TEXT');

  // Local password reset tokens (for forgot-password -> reset-password flow)
  db.exec(`
    CREATE TABLE IF NOT EXISTS "local_reset_tokens" (
      "token" TEXT PRIMARY KEY,
      "user_id" TEXT NOT NULL,
      "email" TEXT NOT NULL,
      "expires_at" INTEGER NOT NULL,
      "used" INTEGER NOT NULL DEFAULT 0
    );
  `);

  // Empty tables that export-to-sqlite.mjs may have skipped
  db.exec(`
    CREATE TABLE IF NOT EXISTS "issues" (
      "issue_id" INTEGER PRIMARY KEY AUTOINCREMENT,
      "project_id" INTEGER NOT NULL,
      "title" TEXT,
      "description" TEXT,
      "category" TEXT,
      "severity" TEXT,
      "priority" TEXT,
      "status" TEXT DEFAULT 'Open',
      "assigned_to" TEXT,
      "assigned_name" TEXT,
      "reported_by" TEXT,
      "reported_date" TEXT,
      "due_date" TEXT,
      "resolved_date" TEXT,
      "solution" TEXT,
      "attachment" TEXT,
      "created_by" TEXT,
      "updated_by" TEXT,
      "created_at" TEXT DEFAULT (datetime('now')),
      "updated_at" TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS "diary_logs" (
      "diary_id" INTEGER PRIMARY KEY AUTOINCREMENT,
      "project_id" INTEGER NOT NULL,
      "entry_date" TEXT,
      "date" TEXT,
      "title" TEXT,
      "summary" TEXT,
      "description" TEXT,
      "notes" TEXT,
      "weather" TEXT,
      "author" TEXT,
      "logged_by" TEXT,
      "category" TEXT,
      "attachment" TEXT,
      "created_by" TEXT,
      "updated_by" TEXT,
      "created_at" TEXT DEFAULT (datetime('now')),
      "updated_at" TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS "task_comments" (
      "id" INTEGER PRIMARY KEY AUTOINCREMENT,
      "task_id" INTEGER NOT NULL,
      "project_id" INTEGER NOT NULL,
      "user_id" TEXT,
      "author" TEXT,
      "comment_text" TEXT NOT NULL,
      "created_at" TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS "project_shares" (
      "project_id" INTEGER NOT NULL,
      "user_id" TEXT NOT NULL,
      "shared_by" TEXT,
      "created_at" TEXT DEFAULT (datetime('now')),
      PRIMARY KEY ("project_id", "user_id")
    );

    CREATE TABLE IF NOT EXISTS "project_reports" (
      "id" INTEGER PRIMARY KEY AUTOINCREMENT,
      "project_id" INTEGER NOT NULL,
      "title" TEXT,
      "report_data" TEXT,
      "created_by" TEXT,
      "created_at" TEXT DEFAULT (datetime('now')),
      "updated_at" TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS "password_reset_requests" (
      "id" INTEGER PRIMARY KEY AUTOINCREMENT,
      "email" TEXT NOT NULL,
      "requested_at" TEXT DEFAULT (datetime('now')),
      "status" TEXT DEFAULT 'pending'
    );

    CREATE TABLE IF NOT EXISTS "role_change_audit" (
      "id" INTEGER PRIMARY KEY AUTOINCREMENT,
      "actor_user_id" TEXT NOT NULL,
      "actor_email" TEXT,
      "target_user_id" TEXT NOT NULL,
      "target_email" TEXT NOT NULL,
      "old_role" TEXT NOT NULL,
      "new_role" TEXT NOT NULL,
      "status" TEXT NOT NULL,
      "error_message" TEXT,
      "created_at" TEXT DEFAULT (datetime('now')),
      "completed_at" TEXT
    );
  `);

  const profileCols = getTableColumns(db, 'profiles');
  if (profileCols.includes('user_id')) {
    db.exec('CREATE UNIQUE INDEX IF NOT EXISTS "idx_profiles_user_id" ON "profiles"("user_id");');
  }

  ensureColumn(db, 'team_members', 'supabase_user_id', 'TEXT');
  ensureUniqueIntegerIdentifier(db, 'team_members', 'team_member_id', 'id');
  ensureUniqueIntegerIdentifier(db, 'weekly_reports', 'weekly_report_id');
  if (getTableColumns(db, 'team_members').includes('supabase_user_id')) {
    db.exec('CREATE INDEX IF NOT EXISTS "idx_team_members_supabase_project" ON "team_members"("supabase_user_id", "project_id");');
  }
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  if (!stored || typeof stored !== 'string') return false;
  const parts = stored.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hashHex] = parts;
  const derived = crypto.scryptSync(String(password), salt, 64);
  const expected = Buffer.from(hashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

module.exports = {
  DB_PATH,
  TABLE_PK,
  ALLOWED_TABLES,
  getDb,
  getTableColumns,
  hashPassword,
  verifyPassword,
};
