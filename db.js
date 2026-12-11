'use strict';

const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

// On Railway, write to the attached volume (Railway sets RAILWAY_VOLUME_MOUNT_PATH for it).
// Without a volume the container disk is wiped on every deploy, so we flag that as non-persistent.
const onRailway = !!process.env.RAILWAY_PROJECT_ID;
const DATA_DIR = process.env.DATA_DIR || process.env.RAILWAY_VOLUME_MOUNT_PATH || path.join(__dirname, 'data');
const persistent = !onRailway || !!process.env.DATA_DIR || !!process.env.RAILWAY_VOLUME_MOUNT_PATH;
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const DB_FILE = path.join(DATA_DIR, 'moodlecopy.db');
const freshDb = !fs.existsSync(DB_FILE);
const db = new Database(DB_FILE);
console.log(`[db] ${DB_FILE} | ${freshDb ? 'ÚJ, üres adatbázis' : 'meglévő adatbázis'} | tartós tárhely: ${persistent ? 'igen' : 'NEM'}`);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  email      TEXT NOT NULL UNIQUE,
  pass_hash  TEXT NOT NULL,
  role       TEXT NOT NULL CHECK (role IN ('admin','teacher','student')),
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS courses (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tests (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  course_id   INTEGER REFERENCES courses(id) ON DELETE CASCADE,
  time_limit  INTEGER NOT NULL DEFAULT 60,
  infinite    INTEGER NOT NULL DEFAULT 1,
  created_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS questions (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  test_id      INTEGER NOT NULL REFERENCES tests(id) ON DELETE CASCADE,
  type         TEXT NOT NULL CHECK (type IN ('multiple','truefalse','fillin')),
  text         TEXT NOT NULL,
  options      TEXT NOT NULL DEFAULT '[]',
  correct      TEXT NOT NULL DEFAULT '[]',
  correct_text TEXT NOT NULL DEFAULT '',
  multi_correct INTEGER NOT NULL DEFAULT 0,
  explanation  TEXT NOT NULL DEFAULT '',
  position     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS results (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
  user_name  TEXT NOT NULL,
  test_id    INTEGER REFERENCES tests(id) ON DELETE SET NULL,
  test_name  TEXT NOT NULL,
  score      INTEGER NOT NULL,
  total      INTEGER NOT NULL,
  pct        INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS activity (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  message    TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS progress (
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  test_id    INTEGER NOT NULL REFERENCES tests(id) ON DELETE CASCADE,
  data       TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, test_id)
);

CREATE TABLE IF NOT EXISTS sessions (
  token      TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);
`);

// ── Migration: add status column if not exists ──
try {
  db.prepare("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'").run();
} catch (e) { /* már létezik */ }
try {
  db.prepare('ALTER TABLE courses ADD COLUMN created_by INTEGER REFERENCES users(id) ON DELETE SET NULL').run();
} catch (e) { /* már létezik */ }

// ── Seed default admin (admin@admin.hu / admin) ──
const userCount = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
if (userCount === 0) {
  db.prepare(
    'INSERT INTO users (name, email, pass_hash, role, created_at) VALUES (?, ?, ?, ?, ?)'
  ).run('Admin', 'admin@admin.hu', bcrypt.hashSync('admin', 10), 'admin', Date.now());
}

// ── Activity log helper (keeps last 100) ──
function logActivity(message) {
  db.prepare('INSERT INTO activity (message, created_at) VALUES (?, ?)').run(message, Date.now());
  db.prepare(
    'DELETE FROM activity WHERE id NOT IN (SELECT id FROM activity ORDER BY id DESC LIMIT 100)'
  ).run();
}

const storage = { persistent, path: DATA_DIR };

module.exports = { db, bcrypt, logActivity, storage };
