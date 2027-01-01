-- What an approval of an operation was given for, besides the action and the object: the amount, the receiver.
ALTER TABLE access_requests ADD COLUMN details jsonb NOT NULL DEFAULT '{}';
