-- From where an API token works; NULL is anywhere. A stolen one is of no use elsewhere, and its owner hears of the attempt.
ALTER TABLE api_tokens ADD COLUMN networks cidr[],
  ADD COLUMN refused_at timestamptz;     -- when it was last recorded that somebody tried it from elsewhere
-- When administrators were last told that a webhook does not take its messages.
ALTER TABLE webhooks ADD COLUMN told_at timestamptz;
