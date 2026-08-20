ALTER TABLE accounts ADD COLUMN priority INTEGER NOT NULL DEFAULT 100 CHECK(priority BETWEEN 1 AND 999);
ALTER TABLE accounts ADD COLUMN timeout_seconds INTEGER NOT NULL DEFAULT 12 CHECK(timeout_seconds BETWEEN 3 AND 60);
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
