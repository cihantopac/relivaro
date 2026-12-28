-- What the migration added goes again; that is the purpose of this file.
DROP TABLE ledger_note;
ALTER TABLE ledger DROP COLUMN note;
