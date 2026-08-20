CREATE TABLE IF NOT EXISTS quota (
  day TEXT NOT NULL,
  key TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0 CHECK(count >= 0),
  PRIMARY KEY(day,key)
);
CREATE INDEX IF NOT EXISTS idx_quota_day ON quota(day);

CREATE TABLE IF NOT EXISTS blacklist (
  entry TEXT PRIMARY KEY,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_auth (
  password_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS view_logs (
  email TEXT PRIMARY KEY,
  count INTEGER NOT NULL DEFAULT 0,
  times TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY,
  account_name TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT 'custom',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
  imap_host TEXT NOT NULL,
  imap_port INTEGER NOT NULL DEFAULT 993,
  use_ssl INTEGER NOT NULL DEFAULT 1 CHECK(use_ssl IN (0,1)),
  imap_user TEXT NOT NULL,
  imap_password TEXT NOT NULL,
  mailbox TEXT NOT NULL DEFAULT 'INBOX',
  priority INTEGER NOT NULL DEFAULT 100 CHECK(priority BETWEEN 1 AND 999),
  timeout_seconds INTEGER NOT NULL DEFAULT 12 CHECK(timeout_seconds BETWEEN 3 AND 60),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_accounts_enabled_priority ON accounts(enabled,priority,account_name);

CREATE TABLE IF NOT EXISTS share_links (
  token TEXT PRIMARY KEY, email TEXT NOT NULL, created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, max_uses INTEGER NOT NULL CHECK(max_uses BETWEEN 1 AND 1000),
  uses INTEGER NOT NULL DEFAULT 0 CHECK(uses >= 0), enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1))
);
CREATE INDEX IF NOT EXISTS idx_share_links_created ON share_links(created_at DESC);

CREATE TABLE IF NOT EXISTS account_performance (
  account_id TEXT PRIMARY KEY, queries INTEGER NOT NULL DEFAULT 0, successes INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0, emails INTEGER NOT NULL DEFAULT 0, total_ms INTEGER NOT NULL DEFAULT 0,
  last_ms INTEGER, last_error TEXT NOT NULL DEFAULT '', last_at TEXT,
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS account_health (
  account_id TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'unknown', consecutive_failures INTEGER NOT NULL DEFAULT 0,
  open_until INTEGER NOT NULL DEFAULT 0, last_success TEXT, last_failure TEXT, last_error TEXT NOT NULL DEFAULT '',
  FOREIGN KEY(account_id) REFERENCES accounts(id) ON DELETE CASCADE
);
