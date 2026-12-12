-- 005_settings: values set on the Settings page (roadmap D52). A row overrides the worker's
-- environment variable of the same name; no row means the environment value (or the default)
-- applies. Only the worker writes; keys are checked against an allow list in the code.
-- Not "settings": that name marks a legacy v0.1.x database (roadmap D8).

CREATE TABLE ui_settings (
  key         TEXT PRIMARY KEY CHECK (length(key) BETWEEN 1 AND 64),
  value       TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 1024),
  updated_at  TEXT NOT NULL
);

-- Effective settings with their source (ui, env, default) as JSON, written by the worker so
-- that web can show them without the worker's environment. NULL: not reported yet.
ALTER TABLE worker_status ADD COLUMN settings_json TEXT NULL;
