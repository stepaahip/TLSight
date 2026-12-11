-- 003_endpoint_cas: custom CA certificates per endpoint (D47). When an endpoint has any, its
-- verifying handshake trusts only these certificates, not the system CA store.

CREATE TABLE endpoint_cas (
  endpoint_id         INTEGER NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
  position            INTEGER NOT NULL CHECK (position BETWEEN 0 AND 4),
  fingerprint_sha256  TEXT    NOT NULL CHECK (length(fingerprint_sha256) = 64),
  der                 BLOB    NOT NULL CHECK (length(der) BETWEEN 1 AND 65536),
  subject             TEXT    NOT NULL,
  issuer              TEXT    NOT NULL,
  not_after_utc       TEXT    NOT NULL,
  added_at            TEXT    NOT NULL,
  PRIMARY KEY (endpoint_id, position)
);
