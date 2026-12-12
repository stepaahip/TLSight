-- 002_certificates: raw certificates and chains per check (Phase 5, roadmap D25, D46).
-- First migration after 001: the real host has data, so 001 is no longer edited (D46).

-- One row per distinct certificate (deduplicated by SHA-256 fingerprint of the DER).
CREATE TABLE certificates (
  fingerprint_sha256  TEXT    PRIMARY KEY CHECK (length(fingerprint_sha256) = 64),
  der                 BLOB    NOT NULL CHECK (length(der) BETWEEN 1 AND 65536),
  subject             TEXT    NOT NULL,
  issuer              TEXT    NOT NULL,
  not_after_utc       TEXT    NOT NULL,
  first_seen_at       TEXT    NOT NULL
);

-- PKCS#7 per distinct chain, built by the worker (web has no `cryptography`, D13).
-- chain_sha256: SHA-256 over the member fingerprints in order.
CREATE TABLE chain_bundles (
  chain_sha256  TEXT  PRIMARY KEY CHECK (length(chain_sha256) = 64),
  p7b           BLOB  NOT NULL
);

-- Which chains a check saw: as presented by the server, and as verified to a trusted root.
CREATE TABLE check_chains (
  check_id      INTEGER NOT NULL REFERENCES checks (id) ON DELETE CASCADE,
  kind          TEXT    NOT NULL CHECK (kind IN ('presented', 'verified')),
  chain_sha256  TEXT    NOT NULL REFERENCES chain_bundles (chain_sha256),
  PRIMARY KEY (check_id, kind)
);

CREATE INDEX ix_check_chains_bundle ON check_chains (chain_sha256);

CREATE TABLE check_certificates (
  check_id            INTEGER NOT NULL REFERENCES checks (id) ON DELETE CASCADE,
  kind                TEXT    NOT NULL CHECK (kind IN ('presented', 'verified')),
  position            INTEGER NOT NULL CHECK (position BETWEEN 0 AND 9),
  fingerprint_sha256  TEXT    NOT NULL REFERENCES certificates (fingerprint_sha256),
  PRIMARY KEY (check_id, kind, position)
);

CREATE INDEX ix_check_certificates_cert ON check_certificates (fingerprint_sha256);

-- Retention (CHECK_RETENTION_DAYS) deletes old checks by date.
CREATE INDEX ix_checks_checked_at ON checks (checked_at);
