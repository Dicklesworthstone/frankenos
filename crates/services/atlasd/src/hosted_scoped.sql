-- The scoped projection of a hosted log for one caller (`FOS-INV-32`, `docs/spec/atlas.md`).
-- Hidden rows never enter this database, every sequence column holds a dense visible position
-- (`1, 2, 3, ...`), and `witness_meta.chain_hash` and `events.record_hash` are omitted because
-- Witness hashes change with every hidden predecessor record.
CREATE TABLE witness_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    applied_seq INTEGER NOT NULL,
    schema_version INTEGER NOT NULL
);
CREATE TABLE events (
    seq INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    principal TEXT NOT NULL,
    op_id TEXT NOT NULL,
    event TEXT,
    path TEXT,
    payload TEXT NOT NULL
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
CREATE TABLE slots (
    slot_id TEXT NOT NULL,
    pool TEXT NOT NULL,
    holder TEXT NOT NULL,
    session_id TEXT,
    fence_token INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    valid_from_seq INTEGER NOT NULL,
    valid_to_seq INTEGER,
    PRIMARY KEY (slot_id, valid_from_seq)
);
CREATE UNIQUE INDEX one_slot ON slots (slot_id) WHERE valid_to_seq IS NULL;
CREATE TABLE mail (
    message_id TEXT NOT NULL,
    event_seq INTEGER,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_digest TEXT NOT NULL,
    deliveries INTEGER NOT NULL,
    acked INTEGER NOT NULL,
    imported TEXT,
    valid_from_seq INTEGER NOT NULL,
    valid_to_seq INTEGER,
    PRIMARY KEY (message_id, valid_from_seq)
);
CREATE UNIQUE INDEX one_mail ON mail (message_id) WHERE valid_to_seq IS NULL;
CREATE TABLE mail_admissions (
    op_id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    has_session INTEGER NOT NULL CHECK (has_session IN (0, 1)),
    sender_session TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    recipient TEXT NOT NULL,
    content_digest TEXT,
    message_id TEXT,
    method TEXT NOT NULL,
    UNIQUE (principal, has_session, sender_session, idempotency_key, method)
);
CREATE UNIQUE INDEX one_allocated_mail ON mail_admissions (message_id) WHERE message_id IS NOT NULL;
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
