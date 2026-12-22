-- The log of the hosted plane as tables. `events` holds every record. A row of any other table says
-- for which prefixes it holds: from `valid_from_seq` on and, once `valid_to_seq` is set, only up to
-- the one before it. The unique indexes keep one current row for each key.
CREATE TABLE witness_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    applied_seq INTEGER NOT NULL,
    chain_hash TEXT NOT NULL,
    schema_version INTEGER NOT NULL
);
CREATE TABLE events (
    seq INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    principal TEXT NOT NULL,
    op_id TEXT NOT NULL,
    event TEXT,
    path TEXT,
    payload TEXT NOT NULL,
    record_hash TEXT NOT NULL
);
CREATE INDEX events_by_principal ON events (principal, seq);
CREATE TABLE sessions (
    session_id TEXT NOT NULL,
    principal TEXT NOT NULL,
    alias TEXT NOT NULL,
    zone_id TEXT NOT NULL,
    posture TEXT NOT NULL,
    valid_from_seq INTEGER NOT NULL,
    valid_to_seq INTEGER,
    PRIMARY KEY (session_id, valid_from_seq)
);
CREATE UNIQUE INDEX one_session ON sessions (session_id) WHERE valid_to_seq IS NULL;
CREATE TABLE leases (
    path TEXT NOT NULL,
    lease_id TEXT NOT NULL,
    holder TEXT NOT NULL,
    fence_token INTEGER NOT NULL,
    reason TEXT NOT NULL,
    expires_at_ms INTEGER,
    conflicts INTEGER NOT NULL,
    valid_from_seq INTEGER NOT NULL,
    valid_to_seq INTEGER,
    PRIMARY KEY (path, valid_from_seq)
);
CREATE UNIQUE INDEX one_lease ON leases (path) WHERE valid_to_seq IS NULL;
CREATE TABLE mail (
    message_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_digest TEXT NOT NULL,
    deliveries INTEGER NOT NULL,
    acked INTEGER NOT NULL,
    valid_from_seq INTEGER NOT NULL,
    valid_to_seq INTEGER,
    PRIMARY KEY (message_id, valid_from_seq)
);
CREATE UNIQUE INDEX one_mail ON mail (sender, idempotency_key) WHERE valid_to_seq IS NULL;
CREATE TABLE depot_roots (
    domain TEXT NOT NULL,
    root_name TEXT NOT NULL,
    digest TEXT NOT NULL,
    generation INTEGER NOT NULL,
    owner TEXT NOT NULL,
    valid_from_seq INTEGER NOT NULL,
    valid_to_seq INTEGER,
    PRIMARY KEY (domain, root_name, valid_from_seq)
);
CREATE UNIQUE INDEX one_root ON depot_roots (domain, root_name) WHERE valid_to_seq IS NULL;
CREATE TABLE operations (
    op_id TEXT NOT NULL,
    principal TEXT NOT NULL,
    method TEXT NOT NULL,
    state TEXT NOT NULL,
    intent_seq INTEGER NOT NULL,
    commit_seq INTEGER,
    executions INTEGER NOT NULL,
    receipt TEXT,
    valid_from_seq INTEGER NOT NULL,
    valid_to_seq INTEGER,
    PRIMARY KEY (op_id, valid_from_seq)
);
CREATE UNIQUE INDEX one_operation ON operations (op_id) WHERE valid_to_seq IS NULL;
