PRAGMA application_id = 0x4d535043;
PRAGMA user_version = 2;

CREATE TABLE space (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    id BLOB UNIQUE NOT NULL CHECK(length(id)=16),
    name TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision >= 1),
    members_can_add_channels INTEGER NOT NULL DEFAULT 1 CHECK(members_can_add_channels IN (0,1))
) STRICT;

CREATE TABLE members (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    display TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('owner','admin','member')),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
) STRICT;
CREATE UNIQUE INDEX one_owner ON members(role) WHERE role='owner' AND active;

CREATE TABLE devices (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    member_id BLOB NOT NULL REFERENCES members(id),
    pub BLOB NOT NULL UNIQUE CHECK(length(pub)=65),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
    UNIQUE(id,member_id)
) STRICT;

CREATE TABLE bots (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    name TEXT NOT NULL,
    pub BLOB NOT NULL UNIQUE CHECK(length(pub)=65),
    owner BLOB NOT NULL REFERENCES members(id),
    runner BLOB NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
    FOREIGN KEY (runner,owner) REFERENCES devices(id,member_id)
) STRICT;
CREATE VIEW active_bots AS
    SELECT b.* FROM bots b JOIN devices d ON d.id=b.runner JOIN members m ON m.id=b.owner
    WHERE b.enabled AND m.active AND NOT d.revoked;

CREATE TABLE channels (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    is_general INTEGER NOT NULL CHECK(is_general IN (0,1)),
    creator BLOB REFERENCES members(id),
    CHECK((name='general') = is_general),
    CHECK(NOT is_general OR creator IS NULL)
) STRICT;
CREATE UNIQUE INDEX one_general ON channels(is_general) WHERE is_general;
CREATE TRIGGER keep_general BEFORE DELETE ON channels WHEN OLD.is_general
BEGIN SELECT RAISE(ABORT,'immutable general'); END;
CREATE TRIGGER freeze_general BEFORE UPDATE ON channels WHEN OLD.is_general
BEGIN SELECT RAISE(ABORT,'immutable general'); END;

CREATE TABLE channel_members (
    channel_id BLOB NOT NULL REFERENCES channels(id),
    member_id BLOB NOT NULL REFERENCES members(id),
    PRIMARY KEY(channel_id,member_id)
) STRICT;
CREATE INDEX by_member ON channel_members(member_id,channel_id);
CREATE TABLE channel_bots (
    channel_id BLOB NOT NULL REFERENCES channels(id),
    bot_id BLOB NOT NULL REFERENCES bots(id),
    PRIMARY KEY(channel_id,bot_id)
) STRICT;
CREATE INDEX by_bot ON channel_bots(bot_id,channel_id);

CREATE TABLE receipts (
    actor BLOB NOT NULL REFERENCES devices(pub),
    op BLOB NOT NULL CHECK(length(op)=16),
    intent BLOB NOT NULL CHECK(length(intent)=32),
    result BLOB NOT NULL CHECK(length(result)=16),
    revision INTEGER NOT NULL UNIQUE CHECK(revision>=1),
    PRIMARY KEY(actor,op)
) STRICT;

CREATE TABLE invites (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    issuer BLOB NOT NULL REFERENCES devices(id),
    expires INTEGER NOT NULL CHECK(expires>0),
    closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN (0,1))
) STRICT;
CREATE TABLE pending (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    invite BLOB NOT NULL REFERENCES invites(id),
    applicant BLOB NOT NULL CHECK(length(applicant)=65),
    display TEXT NOT NULL,
    denied INTEGER NOT NULL DEFAULT 0 CHECK(denied IN (0,1)),
    UNIQUE(invite,applicant)
) STRICT;
CREATE VIEW live_invites AS
    SELECT i.* FROM invites i JOIN devices d ON d.id=i.issuer
    JOIN members m ON m.id=d.member_id
    WHERE NOT i.closed AND NOT d.revoked AND m.active AND m.role IN ('owner','admin');

-- Append-only in this version. A message row is also its immutable receipt
-- and change pointer. The file-wide row number never leaves the database.
CREATE TABLE messages (
    file_seq INTEGER PRIMARY KEY,
    id BLOB NOT NULL UNIQUE CHECK(length(id)=16),
    channel BLOB NOT NULL REFERENCES channels(id),
    seq INTEGER NOT NULL CHECK(seq>0),
    member BLOB NOT NULL REFERENCES members(id),
    author BLOB NOT NULL REFERENCES devices(pub),
    signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 16896),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    committed INTEGER NOT NULL CHECK(committed>=0),
    UNIQUE(channel,seq)
) STRICT;
