-- A password that could be short because there was a second factor is not enough once that one is gone.
ALTER TABLE passwords ADD COLUMN short boolean NOT NULL DEFAULT false;
