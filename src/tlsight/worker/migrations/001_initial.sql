-- 001_initial: target schema (architecture §8). The legacy database is not migrated (D8).
-- Until v1.0.0 this file is edited in place and dev databases are recreated (D35).
-- Timestamps: UTC text 'YYYY-MM-DDTHH:MM:SSZ'. Unknown values are NULL, never 0 or ''.

CREATE TABLE endpoints (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,  -- stable, never reused or renumbered
  host        TEXT    NOT NULL CHECK (host <> '' AND host = lower(host) AND length(host) <= 253),
  port        INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  connect_ip  TEXT    NULL     CHECK (connect_ip IS NULL OR connect_ip <> ''),
  enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created_at  TEXT    NOT NULL,
  updated_at  TEXT    NOT NULL
);

-- One endpoint per host + port + connect IP (D26). NULL connect_ip counts as one value.
CREATE UNIQUE INDEX ux_endpoints_target ON endpoints (host, port, ifnull(connect_ip, ''));

CREATE TABLE checks (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_id         INTEGER NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
  checked_at          TEXT    NOT NULL,
  trigger             TEXT    NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
  ok                  INTEGER NOT NULL CHECK (ok IN (0, 1)),
  error               TEXT    NULL,
  connected_ip        TEXT    NULL,   -- address actually used (DNS changes are visible)
  resolved_ips_json   TEXT    NULL,   -- JSON array of all DNS addresses, NULL without lookup (D39)
  duration_ms         INTEGER NULL CHECK (duration_ms IS NULL OR duration_ms >= 0),
  not_before_utc      TEXT    NULL,
  not_after_utc       TEXT    NULL,   -- days left are computed on read, never stored
  subject             TEXT    NULL,
  issuer              TEXT    NULL,
  serial_hex          TEXT    NULL,
  fingerprint_sha256  TEXT    NULL,
  san_dns_json        TEXT    NULL,   -- JSON array
  trust_status        TEXT    NULL CHECK (trust_status IS NULL OR trust_status IN
                        ('trusted', 'untrusted', 'hostname_mismatch', 'error')),
  details_json        TEXT    NULL,   -- architecture §7, Phase 5
  CHECK ((ok = 1 AND error IS NULL) OR (ok = 0 AND error IS NOT NULL))
);

CREATE INDEX ix_checks_endpoint_latest ON checks (endpoint_id, id DESC);

CREATE TABLE alert_state (
  endpoint_id           INTEGER PRIMARY KEY REFERENCES endpoints (id) ON DELETE CASCADE,
  state                 TEXT    NOT NULL CHECK (state IN ('ok', 'expiring', 'expired', 'error')),
  threshold_days        INTEGER NULL,   -- lowest expiry threshold alerted for this certificate
  expired_alerted       INTEGER NOT NULL DEFAULT 0 CHECK (expired_alerted IN (0, 1)),
  fingerprint_sha256    TEXT    NULL,   -- certificate the state belongs to (renewal detection)
  consecutive_failures  INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
  updated_at            TEXT    NOT NULL
);

CREATE TABLE alerts_sent (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_id         INTEGER NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
  kind                TEXT    NOT NULL CHECK (kind IN ('expiring', 'expired', 'error', 'recovery')),
  threshold_days      INTEGER NULL,
  fingerprint_sha256  TEXT    NULL,
  subject             TEXT    NOT NULL,   -- rendered once: retries send the same email
  body                TEXT    NOT NULL,
  status              TEXT    NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
  attempts            INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_error          TEXT    NULL,
  created_at          TEXT    NOT NULL,
  sent_at             TEXT    NULL
);

CREATE INDEX ix_alerts_sent_endpoint ON alerts_sent (endpoint_id, id DESC);
CREATE INDEX ix_alerts_sent_pending ON alerts_sent (status) WHERE status = 'pending';

CREATE TABLE worker_status (
  id                      INTEGER PRIMARY KEY CHECK (id = 1),  -- single row
  started_at              TEXT    NOT NULL,
  heartbeat_at            TEXT    NOT NULL,
  version                 TEXT    NOT NULL,
  commit_sha              TEXT    NULL,
  last_cycle_started_at   TEXT    NULL,
  last_cycle_finished_at  TEXT    NULL,
  last_cycle_checked      INTEGER NULL
);
