-- SB-P1 / SB item 8: integrity of run, approval and audit state.
-- Seals are HMACs computed with a key the database never sees.
ALTER TABLE runs      ADD COLUMN IF NOT EXISTS seal TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS seal TEXT NOT NULL DEFAULT '';
-- Signed run identity of a published workflow (see model.Publication).
ALTER TABLE workflows ADD COLUMN IF NOT EXISTS publication JSONB;

-- Append-only audit and run logs: no UPDATE, no DELETE, for any role that
-- does not own the table (and, via these triggers, not for the owner either).
CREATE OR REPLACE FUNCTION flowpilot_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'flowpilot: % is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_log_append_only ON audit_log;
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION flowpilot_append_only();
DROP TRIGGER IF EXISTS run_logs_append_only ON run_logs;
CREATE TRIGGER run_logs_append_only BEFORE UPDATE OR DELETE ON run_logs
  FOR EACH ROW EXECUTE FUNCTION flowpilot_append_only();

-- Approvals: a decided approval is immutable; only pending -> decided is
-- allowed, and the identifying/context columns can never change.
CREATE OR REPLACE FUNCTION flowpilot_approval_guard() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.status <> 'pending' THEN
      RAISE EXCEPTION 'flowpilot: decided approvals cannot be deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN OLD;
  END IF;
  IF OLD.status <> 'pending' THEN
    RAISE EXCEPTION 'flowpilot: decided approvals are immutable' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NEW.id <> OLD.id OR NEW.run_id <> OLD.run_id OR NEW.node_id <> OLD.node_id OR NEW.context <> OLD.context THEN
    RAISE EXCEPTION 'flowpilot: approval identity/context is immutable' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS approvals_guard ON approvals;
CREATE TRIGGER approvals_guard BEFORE UPDATE OR DELETE ON approvals
  FOR EACH ROW EXECUTE FUNCTION flowpilot_approval_guard();
