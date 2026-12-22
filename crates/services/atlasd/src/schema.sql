CREATE TABLE witness_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    applied_seq INTEGER NOT NULL,
    chain_hash TEXT NOT NULL,
    schema_version INTEGER NOT NULL
);
CREATE TABLE principals (
    id TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    state TEXT NOT NULL,
    valid_from_seq INTEGER NOT NULL,
    valid_to_seq INTEGER,
    PRIMARY KEY (id, valid_from_seq)
);
CREATE TABLE leases (
    id TEXT NOT NULL,
    path TEXT NOT NULL,
    holder TEXT NOT NULL,
    fence_token INTEGER NOT NULL,
    state TEXT NOT NULL,
    valid_from_seq INTEGER NOT NULL,
    valid_to_seq INTEGER,
    PRIMARY KEY (id, valid_from_seq)
);
