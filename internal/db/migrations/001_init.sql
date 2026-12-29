-- Every tenant table carries tenant_id in its primary key, unique constraints and foreign keys (TN-01).
-- Row-level security is a second barrier; queries also filter by tenant_id themselves (TN-03).

CREATE FUNCTION app_tenant() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT nullif(current_setting('app.tenant', true), '')::uuid $$;

CREATE FUNCTION app_platform() RETURNS boolean LANGUAGE sql STABLE AS
$$ SELECT coalesce(current_setting('app.platform', true), '') = 'on' $$;

CREATE TABLE tenants (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  slug       text NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9-]{1,38}$'),
  name       text NOT NULL,
  status     text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  settings   jsonb NOT NULL DEFAULT '{}',
  epoch      int NOT NULL DEFAULT 1,
  revision   bigint NOT NULL DEFAULT 0,   -- bumped first in every authorization write: orders and serializes them
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE tenant_domains (
  host        text NOT NULL CHECK (host = lower(host)),
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  token       text NOT NULL,
  verified_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, host)
);
-- Whoever proves control has the name. An unproven claim keeps nobody out.
CREATE UNIQUE INDEX tenant_domains_owner ON tenant_domains (host) WHERE verified_at IS NOT NULL;

-- ---------------------------------------------------------------- directory
CREATE TABLE users (
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id             uuid NOT NULL DEFAULT uuidv7(),
  kind           text NOT NULL DEFAULT 'human' CHECK (kind IN ('human','service')),
  username       text NOT NULL,
  username_key   text NOT NULL,
  email          text,
  email_key      text,
  email_verified boolean NOT NULL DEFAULT false,
  phone          text,
  phone_verified boolean NOT NULL DEFAULT false,
  name           text NOT NULL DEFAULT '',
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('invited','active','suspended')),
  attributes     jsonb NOT NULL DEFAULT '{}',
  external_id    text,
  managed_by     text NOT NULL DEFAULT '',  -- 'scim': created and kept up to date from outside
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  last_login_at  timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, username_key),
  UNIQUE (tenant_id, email_key),
  UNIQUE (tenant_id, phone),
  UNIQUE (tenant_id, external_id)
);
CREATE TABLE groups (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id          uuid NOT NULL DEFAULT uuidv7(),
  kind        text NOT NULL DEFAULT 'group' CHECK (kind IN ('group','organization','department','team')),
  name        text NOT NULL,
  name_key    text NOT NULL,
  description text NOT NULL DEFAULT '',
  attributes  jsonb NOT NULL DEFAULT '{}',
  external_id text,
  managed_by  text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, kind, name_key),
  UNIQUE (tenant_id, external_id)
);

-- ---------------------------------------------------------------- credentials
CREATE TABLE passwords (
  tenant_id   uuid NOT NULL,
  user_id     uuid NOT NULL,
  hash        text NOT NULL,
  must_change boolean NOT NULL DEFAULT false,
  changed_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE passkeys (
  tenant_id    uuid NOT NULL,
  id           bytea NOT NULL,
  user_id      uuid NOT NULL,
  name         text NOT NULL,
  credential   jsonb NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON passkeys (tenant_id, user_id);
CREATE TABLE totps (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL DEFAULT uuidv7(),
  user_id      uuid NOT NULL,
  name         text NOT NULL,
  secret       bytea NOT NULL,              -- encrypted
  last_step    bigint NOT NULL DEFAULT 0,   -- each time step works once
  confirmed_at timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON totps (tenant_id, user_id);
CREATE TABLE recovery_codes (
  tenant_id   uuid NOT NULL,
  user_id     uuid NOT NULL,
  hash        bytea NOT NULL,
  consumed_at timestamptz,
  PRIMARY KEY (tenant_id, user_id, hash),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
-- Invitations, resets, verification, email and SMS codes, sign-in links.
CREATE TABLE one_time_tokens (
  tenant_id   uuid NOT NULL,
  hash        bytea NOT NULL,
  purpose     text NOT NULL,
  user_id     uuid,
  data        jsonb NOT NULL DEFAULT '{}',
  expires_at  timestamptz NOT NULL,
  consumed_at timestamptz,
  PRIMARY KEY (tenant_id, hash),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON one_time_tokens (expires_at);
CREATE TABLE api_tokens (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL DEFAULT uuidv7(),
  hash         bytea NOT NULL,
  user_id      uuid NOT NULL,
  name         text NOT NULL,
  scopes       text[] NOT NULL,
  expires_at   timestamptz NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz,
  revoked_at   timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, hash),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE throttles (
  tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  key           text NOT NULL,
  fails         int NOT NULL,
  last_at       timestamptz NOT NULL,
  blocked_until timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, key)
);
CREATE TABLE devices (
  tenant_id  uuid NOT NULL,
  user_id    uuid NOT NULL,
  hash       bytea NOT NULL,
  label      text NOT NULL,
  network    text NOT NULL,
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id, hash),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- ---------------------------------------------------------------- sessions and sign-in
CREATE TABLE sessions (
  tenant_id     uuid NOT NULL,
  id            uuid NOT NULL DEFAULT uuidv7(),
  hash          bytea NOT NULL,
  user_id       uuid NOT NULL,
  amr           text[] NOT NULL,
  aal           int NOT NULL,
  risk          int NOT NULL DEFAULT 0,
  auth_time     timestamptz NOT NULL DEFAULT now(),
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  idle_seconds  int NOT NULL,
  expires_at    timestamptz NOT NULL,
  revoked_at    timestamptz,
  ip            text NOT NULL DEFAULT '',
  user_agent    text NOT NULL DEFAULT '',
  connection_id uuid,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, hash),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON sessions (tenant_id, user_id);
CREATE INDEX ON sessions (expires_at);
CREATE TABLE login_flows (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  hash       bytea NOT NULL,
  data       jsonb NOT NULL,
  version    int NOT NULL DEFAULT 1,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, hash)
);
CREATE INDEX ON login_flows (expires_at);

-- ---------------------------------------------------------------- applications and OAuth
CREATE TABLE applications (
  tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id             uuid NOT NULL DEFAULT uuidv7(),
  slug           text NOT NULL CHECK (slug ~ '^[a-z][a-z0-9_]{0,38}$'),
  name           text NOT NULL,
  audience       text NOT NULL,
  settings       jsonb NOT NULL DEFAULT '{}',
  active_version int,
  created_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, slug),
  UNIQUE (tenant_id, audience)
);
CREATE TABLE clients (
  tenant_id  uuid NOT NULL,
  id         text NOT NULL,
  app_id     uuid NOT NULL,
  user_id    uuid,                      -- service account used by client_credentials
  settings   jsonb NOT NULL,
  secrets    jsonb NOT NULL DEFAULT '[]', -- [{hash, created_at, expires_at}]
  enabled    boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, app_id) REFERENCES applications(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)
);
CREATE TABLE consents (
  tenant_id  uuid NOT NULL,
  user_id    uuid NOT NULL,
  client_id  text NOT NULL,
  scopes     text[] NOT NULL,
  granted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, user_id, client_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, client_id) REFERENCES clients(tenant_id, id) ON DELETE CASCADE
);
-- One authorization given to one client. Codes, refresh and access tokens hang off it and die with it.
CREATE TABLE grants (
  tenant_id  uuid NOT NULL,
  id         uuid NOT NULL DEFAULT uuidv7(),
  client_id  text NOT NULL,
  user_id    uuid NOT NULL,
  session_id uuid,
  scopes     text[] NOT NULL,
  audience   text[] NOT NULL DEFAULT '{}',
  offline    boolean NOT NULL DEFAULT false,
  auth_time  timestamptz NOT NULL,
  aal        int NOT NULL,
  amr        text[] NOT NULL,
  data       jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, client_id) REFERENCES clients(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, session_id) REFERENCES sessions(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON grants (tenant_id, user_id);
CREATE INDEX ON grants (tenant_id, session_id);
CREATE INDEX ON grants (tenant_id, client_id);
CREATE INDEX ON grants (expires_at);
CREATE TABLE auth_codes (
  tenant_id    uuid NOT NULL,
  hash         bytea NOT NULL,
  grant_id     uuid NOT NULL,
  redirect_uri text NOT NULL,
  challenge    text NOT NULL,
  nonce        text NOT NULL DEFAULT '',
  dpop_jkt     text NOT NULL DEFAULT '',
  expires_at   timestamptz NOT NULL,
  consumed_at  timestamptz,
  PRIMARY KEY (tenant_id, hash),
  FOREIGN KEY (tenant_id, grant_id) REFERENCES grants(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON auth_codes (tenant_id, grant_id);
CREATE TABLE refresh_tokens (
  tenant_id   uuid NOT NULL,
  hash        bytea NOT NULL,
  grant_id    uuid NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  consumed_at timestamptz,
  PRIMARY KEY (tenant_id, hash),
  FOREIGN KEY (tenant_id, grant_id) REFERENCES grants(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON refresh_tokens (tenant_id, grant_id);
CREATE INDEX ON refresh_tokens (expires_at);
CREATE TABLE access_tokens (             -- opaque access tokens only
  tenant_id  uuid NOT NULL,
  hash       bytea NOT NULL,
  grant_id   uuid,
  client_id  text NOT NULL,
  claims     jsonb NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  PRIMARY KEY (tenant_id, hash),
  FOREIGN KEY (tenant_id, grant_id) REFERENCES grants(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, client_id) REFERENCES clients(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON access_tokens (tenant_id, grant_id);
CREATE INDEX ON access_tokens (expires_at);
CREATE TABLE device_codes (
  tenant_id    uuid NOT NULL,
  hash         bytea NOT NULL,
  user_code    text NOT NULL,
  client_id    text NOT NULL,
  data         jsonb NOT NULL,
  grant_id     uuid,
  denied       boolean NOT NULL DEFAULT false,
  last_poll_at timestamptz,
  interval_s   int NOT NULL DEFAULT 5,
  expires_at   timestamptz NOT NULL,
  consumed_at  timestamptz,
  PRIMARY KEY (tenant_id, hash),
  UNIQUE (tenant_id, user_code),
  FOREIGN KEY (tenant_id, client_id) REFERENCES clients(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, grant_id) REFERENCES grants(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON device_codes (expires_at);
CREATE TABLE pushed_requests (
  tenant_id   uuid NOT NULL,
  hash        bytea NOT NULL,
  client_id   text NOT NULL,
  params      jsonb NOT NULL,
  expires_at  timestamptz NOT NULL,
  consumed_at timestamptz,
  PRIMARY KEY (tenant_id, hash),
  FOREIGN KEY (tenant_id, client_id) REFERENCES clients(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON pushed_requests (expires_at);
-- Identifiers that may be seen once: client assertions, DPoP proofs, revoked self-contained tokens.
CREATE TABLE seen_ids (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind       text NOT NULL,
  hash       bytea NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, kind, hash)
);
CREATE INDEX ON seen_ids (expires_at);
CREATE TABLE signing_keys (
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id           text NOT NULL,
  alg          text NOT NULL,
  state        text NOT NULL CHECK (state IN ('next','active','retired','revoked')),
  public       jsonb NOT NULL,
  private      bytea,                    -- wrapped; removed when revoked
  created_at   timestamptz NOT NULL DEFAULT now(),
  activated_at timestamptz,
  retired_at   timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX ON signing_keys (tenant_id, alg) WHERE state = 'active';

-- ---------------------------------------------------------------- federation
CREATE TABLE connections (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id         uuid NOT NULL DEFAULT uuidv7(),
  slug       text NOT NULL CHECK (slug ~ '^[a-z][a-z0-9-]{0,38}$'),
  kind       text NOT NULL,
  name       text NOT NULL,
  settings   jsonb NOT NULL,
  secret     bytea,                      -- encrypted
  enabled    boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, slug)
);
CREATE TABLE external_identities (
  tenant_id     uuid NOT NULL,
  connection_id uuid NOT NULL,
  subject       text NOT NULL,
  user_id       uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz,
  PRIMARY KEY (tenant_id, connection_id, subject),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES connections(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON external_identities (tenant_id, user_id);

-- ---------------------------------------------------------------- authorization
-- The one graph: memberships, role assignments, ownership, parents and denials are all rows here.
CREATE TABLE tuples (
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  object_type  text NOT NULL,
  object_id    text NOT NULL,
  relation     text NOT NULL,
  subject_type text NOT NULL,
  subject_id   text NOT NULL,
  subject_rel  text NOT NULL DEFAULT '',
  expires_at   timestamptz,
  source       text NOT NULL DEFAULT '',   -- e.g. request:<id>, scim, connection:<id>
  created_by   text NOT NULL DEFAULT '',
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_rel)
);
CREATE INDEX tuples_by_subject ON tuples (tenant_id, subject_type, subject_id, subject_rel, object_type, relation, object_id);
CREATE INDEX ON tuples (expires_at) WHERE expires_at IS NOT NULL;
CREATE TABLE roles (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name        text NOT NULL,
  description text NOT NULL DEFAULT '',
  permissions text[] NOT NULL,
  includes    text[] NOT NULL DEFAULT '{}',
  effective   text[] NOT NULL,             -- permissions of this role and everything it includes
  builtin     boolean NOT NULL DEFAULT false,
  settings    jsonb NOT NULL DEFAULT '{}', -- request rules: requestable, approvals, max_minutes
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, name)
);
CREATE TABLE sod_rules (
  tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id          uuid NOT NULL DEFAULT uuidv7(),
  name        text NOT NULL,
  roles       text[] NOT NULL,
  max_held    int NOT NULL DEFAULT 1,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE policy_versions (
  tenant_id    uuid NOT NULL,
  app_id       uuid NOT NULL,
  version      int NOT NULL,
  model        jsonb NOT NULL,
  policies     text NOT NULL,
  scenarios    jsonb NOT NULL DEFAULT '[]',
  note         text NOT NULL DEFAULT '',
  state        text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','review','published')),
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  approved_by  text,
  published_by text,
  published_at timestamptz,
  PRIMARY KEY (tenant_id, app_id, version),
  FOREIGN KEY (tenant_id, app_id) REFERENCES applications(tenant_id, id) ON DELETE CASCADE
);
ALTER TABLE applications ADD FOREIGN KEY (tenant_id, id, active_version)
  REFERENCES policy_versions(tenant_id, app_id, version) DEFERRABLE INITIALLY DEFERRED;
CREATE FUNCTION policy_versions_frozen() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.state <> 'draft' AND (NEW.model, NEW.policies, NEW.scenarios, NEW.created_by) IS DISTINCT FROM
                              (OLD.model, OLD.policies, OLD.scenarios, OLD.created_by) THEN
    RAISE EXCEPTION 'policy version % is frozen', OLD.version USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF OLD.state = 'published' AND NEW.state <> 'published' THEN
    RAISE EXCEPTION 'policy version % is published', OLD.version USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER frozen BEFORE UPDATE ON policy_versions FOR EACH ROW EXECUTE FUNCTION policy_versions_frozen();

-- Change feed for remote evaluators. Ordered by the tenant revision, never by a sequence (EXP-03).
CREATE TABLE changes (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  revision  bigint NOT NULL,
  n         int NOT NULL,
  kind      text NOT NULL,
  data      jsonb NOT NULL,
  at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, revision, n)
);

-- Bounded authority passed from one principal to another, or to whoever holds a capability token.
CREATE TABLE delegations (
  tenant_id     uuid NOT NULL,
  id            uuid NOT NULL DEFAULT uuidv7(),
  parent_id     uuid,
  delegator_id  uuid NOT NULL,
  delegatee_id  uuid,
  token_hash    bytea,
  actions       text[] NOT NULL,
  object_type   text NOT NULL,
  object_id     text NOT NULL,             -- '*' means every object of the type
  redelegate    boolean NOT NULL DEFAULT false,
  reason        text NOT NULL DEFAULT '',
  not_before    timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  revoked_at    timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, token_hash),
  CHECK ((delegatee_id IS NULL) <> (token_hash IS NULL)),
  FOREIGN KEY (tenant_id, delegator_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, delegatee_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, parent_id) REFERENCES delegations(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON delegations (tenant_id, delegatee_id);

-- ---------------------------------------------------------------- governance
CREATE TABLE access_requests (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL DEFAULT uuidv7(),
  kind         text NOT NULL CHECK (kind IN ('role','operation','emergency')),
  requester_id uuid NOT NULL,
  role         text NOT NULL DEFAULT '',
  action       text NOT NULL DEFAULT '',
  object_type  text NOT NULL,
  object_id    text NOT NULL,
  reason       text NOT NULL,
  minutes      int NOT NULL CHECK (minutes > 0),
  needed       int NOT NULL,               -- approvals required
  state        text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','rejected','cancelled','expired')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  decided_at   timestamptz,
  expires_at   timestamptz NOT NULL,       -- while pending: deadline; once approved: end of access
  reviewed_by  text,                       -- emergency access: who reviewed it afterwards
  reviewed_at  timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, requester_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON access_requests (tenant_id, state, created_at);
CREATE TABLE approvals (
  tenant_id   uuid NOT NULL,
  request_id  uuid NOT NULL,
  approver_id uuid NOT NULL,
  approve     boolean NOT NULL,
  comment     text NOT NULL DEFAULT '',
  at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, request_id, approver_id),
  FOREIGN KEY (tenant_id, request_id) REFERENCES access_requests(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, approver_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE reviews (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id         uuid NOT NULL DEFAULT uuidv7(),
  name       text NOT NULL,
  filter     jsonb NOT NULL,
  due_at     timestamptz NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  closed_at  timestamptz,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE review_items (
  tenant_id  uuid NOT NULL,
  review_id  uuid NOT NULL,
  n          int NOT NULL,
  tuple      jsonb NOT NULL,
  last_used  date,
  keep       boolean,
  decided_by text,
  decided_at timestamptz,
  PRIMARY KEY (tenant_id, review_id, n),
  FOREIGN KEY (tenant_id, review_id) REFERENCES reviews(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE permission_usage (
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  principal_id uuid NOT NULL,
  object_type  text NOT NULL,
  action       text NOT NULL,
  last_used    date NOT NULL,
  PRIMARY KEY (tenant_id, principal_id, object_type, action)
);
CREATE TABLE decision_log (
  tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id           uuid NOT NULL DEFAULT uuidv7(),
  at           timestamptz NOT NULL DEFAULT now(),
  client_id    text NOT NULL,
  principal    text NOT NULL,
  action       text NOT NULL,
  object       text NOT NULL,
  result       text NOT NULL,
  reason       text NOT NULL,
  version      int,
  revision     bigint NOT NULL,
  request      jsonb,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX ON decision_log (at);

-- ---------------------------------------------------------------- audit
CREATE TABLE audit_events (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id         uuid NOT NULL DEFAULT uuidv7(),
  at         timestamptz NOT NULL DEFAULT now(),
  type       text NOT NULL,
  actor      text NOT NULL,          -- opaque ids only: user:<id>, client:<id>, system
  target     text NOT NULL,
  outcome    text NOT NULL,
  data       jsonb NOT NULL,
  commitment bytea,                  -- salted hash of the personal part
  seal       bigint,
  pos        int,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX ON audit_events (tenant_id, at DESC);
CREATE INDEX ON audit_events (tenant_id, id) WHERE seal IS NULL;
CREATE UNIQUE INDEX ON audit_events (tenant_id, seal, pos) WHERE seal IS NOT NULL;
CREATE TABLE audit_personal (        -- erasable without breaking the chain
  tenant_id uuid NOT NULL,
  event_id  uuid NOT NULL,
  user_id   uuid,
  salt      bytea NOT NULL,
  data      jsonb NOT NULL,
  PRIMARY KEY (tenant_id, event_id)
);
CREATE INDEX ON audit_personal (tenant_id, user_id);
CREATE TABLE audit_seals (
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  n         bigint NOT NULL,
  events    int NOT NULL,
  prev      bytea NOT NULL,
  hash      bytea NOT NULL,
  at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, n)
);
CREATE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'audit_events' AND OLD.seal IS NULL AND NEW.seal IS NOT NULL
     AND (NEW.id, NEW.at, NEW.type, NEW.actor, NEW.target, NEW.outcome, NEW.data, NEW.commitment)
         IS NOT DISTINCT FROM (OLD.id, OLD.at, OLD.type, OLD.actor, OLD.target, OLD.outcome, OLD.data, OLD.commitment) THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END $$;
CREATE TRIGGER append_only BEFORE UPDATE ON audit_events FOR EACH ROW EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER append_only BEFORE UPDATE ON audit_seals  FOR EACH ROW EXECUTE FUNCTION audit_append_only();

-- ---------------------------------------------------------------- delivery
CREATE TABLE webhooks (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id         uuid NOT NULL DEFAULT uuidv7(),
  url        text NOT NULL,
  events     text[] NOT NULL,          -- prefixes, '*' for all
  secret     bytea NOT NULL,           -- encrypted
  enabled    boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE outbox (
  tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id         uuid NOT NULL DEFAULT uuidv7(),
  kind       text NOT NULL,            -- email, sms, webhook, logout
  target     text NOT NULL,
  payload    jsonb NOT NULL,
  attempts   int NOT NULL DEFAULT 0,
  next_at    timestamptz NOT NULL DEFAULT now(),
  done_at    timestamptz,
  error      text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX ON outbox (next_at) WHERE done_at IS NULL;

-- ---------------------------------------------------------------- isolation and privileges
DO $$
DECLARE t text;
BEGIN
  FOR t IN SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id'
           WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (tenant_id = app_tenant()) WITH CHECK (tenant_id = app_tenant())', t);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO wardreeve_runtime', t);
  END LOOP;
END $$;
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON tenants USING (id = app_tenant() OR app_platform()) WITH CHECK (id = app_tenant() OR app_platform());
CREATE POLICY platform ON tenant_domains USING (app_platform()) WITH CHECK (app_platform());
GRANT SELECT, INSERT, UPDATE ON tenants TO wardreeve_runtime;
REVOKE UPDATE, DELETE ON audit_events, audit_seals FROM wardreeve_runtime;
GRANT UPDATE (seal, pos) ON audit_events TO wardreeve_runtime;
-- The delivery worker looks for due rows across tenants, then handles each inside its own tenant.
CREATE POLICY platform ON outbox FOR SELECT USING (app_platform());
