-- Maintenance indexes and account_events mirror_pending flag.
-- Eliminates full-table scans during 15-minute maintenance sweeps and on sign-out.

ALTER TABLE account_events ADD COLUMN mirror_pending INTEGER NOT NULL DEFAULT 1;

UPDATE account_events
SET mirror_pending = 0
WHERE NOT EXISTS (
  SELECT 1 FROM json_each(account_events.targets) target
  WHERE NOT EXISTS (
    SELECT 1 FROM json_each(account_events.mirrored_to) done
    WHERE done.value = target.value
  )
);

CREATE TRIGGER IF NOT EXISTS account_events_set_settled_on_insert
AFTER INSERT ON account_events
WHEN NEW.mirror_pending = 1 AND NOT EXISTS (
  SELECT 1 FROM json_each(NEW.targets) target
  WHERE NOT EXISTS (
    SELECT 1 FROM json_each(NEW.mirrored_to) done
    WHERE done.value = target.value
  )
)
BEGIN
  UPDATE account_events SET mirror_pending = 0 WHERE id = NEW.id;
END;

CREATE INDEX IF NOT EXISTS account_events_mirror_pending
  ON account_events(COALESCE(next_retry_at, 0), at, id)
  WHERE mirror_pending = 1;

CREATE INDEX IF NOT EXISTS web_sessions_expiry ON web_sessions(expires_at);
CREATE INDEX IF NOT EXISTS web_sessions_last_seen ON web_sessions(last_seen_at);
CREATE INDEX IF NOT EXISTS oauth_states_expiry ON oauth_states(expires_at);
CREATE INDEX IF NOT EXISTS auth_attempts_window ON auth_attempts(window_start);
CREATE INDEX IF NOT EXISTS recovery_batches_expiry ON recovery_batches(expires_at);
CREATE INDEX IF NOT EXISTS operation_identity_checks_expiry ON operation_identity_checks(expires_at);
CREATE INDEX IF NOT EXISTS session_identity_checks_expiry ON session_identity_checks(expires_at);
CREATE INDEX IF NOT EXISTS enrol_connect_codes_expiry ON enrol_connect_codes(expires_at);
CREATE INDEX IF NOT EXISTS invite_emails_created ON invite_emails(created_at);
CREATE INDEX IF NOT EXISTS workspaces_status_id ON workspaces(status, id);
CREATE INDEX IF NOT EXISTS vault_backup_runs_tenant_outcome_date ON vault_backup_runs(tenant, outcome, date);
