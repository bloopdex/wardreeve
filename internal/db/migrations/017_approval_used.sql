-- An approval of an operation can be used up, so that what one yes was given for does not happen twice.
ALTER TABLE access_requests DROP CONSTRAINT access_requests_state_check,
  ADD CONSTRAINT access_requests_state_check CHECK (state IN ('pending','approved','rejected','cancelled','expired','used'));
