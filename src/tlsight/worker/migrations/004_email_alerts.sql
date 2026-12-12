-- 004_email_alerts: whether the running worker sends alert emails (EMAIL_ALERTS and SMTP set),
-- so that web can show it without reading the worker's configuration. NULL: not reported yet.

ALTER TABLE worker_status ADD COLUMN email_alerts INTEGER NULL CHECK (email_alerts IN (0, 1));
