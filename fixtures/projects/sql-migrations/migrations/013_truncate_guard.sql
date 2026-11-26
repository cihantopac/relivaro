-- Append-only guards: these triggers forbid TRUNCATE, they do not truncate anything.
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON app.audit_entry FOR EACH STATEMENT EXECUTE FUNCTION platform.forbid_modification();
CREATE OR REPLACE TRIGGER audit_no_change
  BEFORE UPDATE OR DELETE OR TRUNCATE ON app.audit_entry
  FOR EACH STATEMENT EXECUTE FUNCTION platform.forbid_modification();
CREATE CONSTRAINT TRIGGER audit_check AFTER INSERT ON app.audit_entry
  FOR EACH ROW EXECUTE FUNCTION platform.check_entry();
TRUNCATE TABLE app.audit_staging; -- expect: rel/destructive-sql-migration
