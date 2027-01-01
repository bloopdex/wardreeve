-- When a client last proved itself, to find those that nobody uses any more. Empty: not since this column exists.
ALTER TABLE clients ADD COLUMN last_used_at timestamptz;
