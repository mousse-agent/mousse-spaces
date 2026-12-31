PRAGMA foreign_keys=OFF;
PRAGMA application_id=1297306695;
PRAGMA user_version=3;
CREATE TABLE admission (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    accounting INTEGER NOT NULL CHECK(accounting=1),
                    version INTEGER NOT NULL CHECK(version>0),
                    max_people INTEGER NOT NULL CHECK(max_people>=0),
                    max_bytes INTEGER NOT NULL CHECK(max_bytes>=0),
                    read_only INTEGER NOT NULL CHECK(read_only IN (0,1))
                 ) STRICT;
INSERT INTO "admission" VALUES(1,1,1,4,4096,0);
CREATE TABLE bots (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    name TEXT NOT NULL,
    pub BLOB NOT NULL UNIQUE CHECK(length(pub)=65),
    owner BLOB NOT NULL REFERENCES members(id),
    runner BLOB NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
    FOREIGN KEY (runner,owner) REFERENCES devices(id,member_id)
) STRICT;
CREATE TABLE channel_bots (
    channel_id BLOB NOT NULL REFERENCES channels(id),
    bot_id BLOB NOT NULL REFERENCES bots(id),
    PRIMARY KEY(channel_id,bot_id)
) STRICT;
CREATE TABLE channel_members (
    channel_id BLOB NOT NULL REFERENCES channels(id),
    member_id BLOB NOT NULL REFERENCES members(id),
    PRIMARY KEY(channel_id,member_id)
) STRICT;
CREATE TABLE channels (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    is_general INTEGER NOT NULL CHECK(is_general IN (0,1)),
    creator BLOB REFERENCES members(id),
    CHECK((name='general') = is_general),
    CHECK(NOT is_general OR creator IS NULL)
) STRICT;
INSERT INTO "channels" VALUES(X'8EBFF2CFA0A3A86756A48B361184AED5','general',1,NULL);
CREATE TABLE devices (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    member_id BLOB NOT NULL REFERENCES members(id),
    pub BLOB NOT NULL UNIQUE CHECK(length(pub)=65),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)), endpoint_ref BLOB CHECK(endpoint_ref IS NULL OR length(endpoint_ref)=32), source TEXT CHECK(source IS NULL OR source IN ('init','invite','account','approval','legacy')), added_at INTEGER CHECK(added_at IS NULL OR added_at>=0),
    UNIQUE(id,member_id)
) STRICT;
INSERT INTO "devices" VALUES(X'425B2E4462B0CA86F8874C6D8E59E88C',X'F949E4654B558450C361FD9209DA9E33',X'046FF03B949241CE1DADD43519E6960E0A85B41A69A05C328103AA2BCE1594CA163C4F753A55BF01DC53F6C0B0C7EEE78B40C6FF7D25A96E2282B989CEF71C144A',0,X'8080808080808080808080808080808080808080808080808080808080808080','init',1798705992610);
CREATE TABLE enrollment_log(
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             event TEXT NOT NULL CHECK(event IN ('init','invite','bind','backfill','revoke_device','revoke_endpoint','cancel_pending')),
             device_id BLOB CHECK(device_id IS NULL OR length(device_id)=16),
             member_id BLOB CHECK(member_id IS NULL OR length(member_id)=16),
             endpoint_ref BLOB CHECK(endpoint_ref IS NULL OR length(endpoint_ref)=32),
             source TEXT,
             created_at INTEGER NOT NULL CHECK(created_at>=0)
         ) STRICT;
INSERT INTO "enrollment_log" VALUES(1,'init',X'425B2E4462B0CA86F8874C6D8E59E88C',X'F949E4654B558450C361FD9209DA9E33',X'8080808080808080808080808080808080808080808080808080808080808080','init',1798705992610);
CREATE TABLE genesis (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            owner BLOB NOT NULL CHECK(length(owner)=16),
            device BLOB NOT NULL CHECK(length(device)=65),
            signed BLOB NOT NULL
         ) STRICT;
CREATE TABLE genesis_allowed (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1)
         ) STRICT;
INSERT INTO "genesis_allowed" VALUES(1);
CREATE TABLE invites (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    issuer BLOB NOT NULL REFERENCES devices(id),
    expires INTEGER NOT NULL CHECK(expires>0),
    closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN (0,1))
, member_issued INTEGER NOT NULL DEFAULT 0
    CHECK(member_issued IN (0,1))) STRICT;
CREATE TABLE members (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    display TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('owner','admin','member')),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
) STRICT;
INSERT INTO "members" VALUES(X'F949E4654B558450C361FD9209DA9E33','Mina','owner',1);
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
INSERT INTO "messages" VALUES(1,X'0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A',X'8EBFF2CFA0A3A86756A48B361184AED5',1,X'F949E4654B558450C361FD9209DA9E33',X'046FF03B949241CE1DADD43519E6960E0A85B41A69A05C328103AA2BCE1594CA163C4F753A55BF01DC53F6C0B0C7EEE78B40C6FF7D25A96E2282B989CEF71C144A',X'A20158C4AB0178186D6F757373652D7370616365732D6D6573736167652D7631020103500707070707070707070707070707070704508EBFF2CFA0A3A86756A48B361184AED505500A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0A0650F949E4654B558450C361FD9209DA9E33075841046FF03B949241CE1DADD43519E6960E0A85B41A69A05C328103AA2BCE1594CA163C4F753A55BF01DC53F6C0B0C7EEE78B40C6FF7D25A96E2282B989CEF71C144A081B000001A2C4EA02000964746578740A664672696461790B80025840FAF4A260399F1CA8F6E0CCFD321A66E423ACF3747831245736ADF3FA460660320A5FCED0719CD4D02B518D3613D8CE048D5FAB1D85E0132C3A524F1A61C2B9C5',X'97C8231269ADFBA8DB1D0AA4CEA5D0F69F707A84D09C7ED5BFD6682DC7A5734C',1798600000000);
CREATE TABLE pending (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    invite BLOB NOT NULL REFERENCES invites(id),
    applicant BLOB NOT NULL CHECK(length(applicant)=65),
    display TEXT NOT NULL,
    denied INTEGER NOT NULL DEFAULT 0 CHECK(denied IN (0,1)),
    UNIQUE(invite,applicant)
) STRICT;
CREATE TABLE pending_endpoint_refs(
             pending BLOB PRIMARY KEY CHECK(length(pending)=16),
             endpoint_ref BLOB NOT NULL CHECK(length(endpoint_ref)=32)
         ) STRICT;
CREATE TABLE person_refs(
    member_id BLOB PRIMARY KEY REFERENCES members(id),
    person_ref BLOB NOT NULL CHECK(length(person_ref)=32)
) STRICT;
INSERT INTO "person_refs" VALUES(X'F949E4654B558450C361FD9209DA9E33',X'7070707070707070707070707070707070707070707070707070707070707070');
CREATE TABLE receipts (
    actor BLOB NOT NULL REFERENCES devices(pub),
    op BLOB NOT NULL CHECK(length(op)=16),
    intent BLOB NOT NULL CHECK(length(intent)=32),
    result BLOB NOT NULL CHECK(length(result)=16),
    revision INTEGER NOT NULL UNIQUE CHECK(revision>=1),
    PRIMARY KEY(actor,op)
) STRICT;
INSERT INTO "receipts" VALUES(X'046FF03B949241CE1DADD43519E6960E0A85B41A69A05C328103AA2BCE1594CA163C4F753A55BF01DC53F6C0B0C7EEE78B40C6FF7D25A96E2282B989CEF71C144A',X'03030303030303030303030303030303',X'F35A3C4591DAE99642CDAC2905C018861309EF4800F8C885F8221669E200EECA',X'8EBFF2CFA0A3A86756A48B361184AED5',1);
CREATE TABLE revoked_endpoints(
             endpoint_ref BLOB PRIMARY KEY CHECK(length(endpoint_ref)=32),
             revoked_at INTEGER NOT NULL CHECK(revoked_at>=0)
         ) STRICT;
CREATE TABLE roster_seq(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    seq INTEGER NOT NULL CHECK(seq>=0)
) STRICT;
INSERT INTO "roster_seq" VALUES(1,2);
CREATE TABLE space (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    id BLOB UNIQUE NOT NULL CHECK(length(id)=16),
    name TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision >= 1),
    members_can_add_channels INTEGER NOT NULL DEFAULT 1 CHECK(members_can_add_channels IN (0,1))
, members_can_invite INTEGER NOT NULL DEFAULT 0
    CHECK(members_can_invite IN (0,1))) STRICT;
INSERT INTO "space" VALUES(1,X'07070707070707070707070707070707','Atlas',1,1,0);
CREATE TABLE stage(
                     singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                     space_id BLOB NOT NULL CHECK(length(space_id)=16),
                     epoch INTEGER NOT NULL CHECK(epoch>0),
                     job_id BLOB NOT NULL CHECK(length(job_id)=16),
                     handle BLOB NOT NULL CHECK(length(handle)=16),
                     state TEXT NOT NULL DEFAULT 'staged' CHECK(state IN ('staged','active','deleted')),
                     initialized_ms INTEGER NOT NULL DEFAULT 0, purge_ms INTEGER NOT NULL DEFAULT 0
                 ) STRICT;
INSERT INTO "stage" VALUES(1,X'07070707070707070707070707070707',12,X'08080808080808080808080808080808',X'8FAFFCCA5D0C17C08613EBE6E22F1A44','active',1798705992613,0);
CREATE TABLE usage_total (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            logical_bytes INTEGER NOT NULL
         ) STRICT;
INSERT INTO "usage_total" VALUES(1,764);
CREATE UNIQUE INDEX one_owner ON members(role) WHERE role='owner' AND active;
CREATE VIEW active_bots AS
    SELECT b.* FROM bots b JOIN devices d ON d.id=b.runner JOIN members m ON m.id=b.owner
    WHERE b.enabled AND m.active AND NOT d.revoked;
CREATE UNIQUE INDEX one_general ON channels(is_general) WHERE is_general;
CREATE TRIGGER keep_general BEFORE DELETE ON channels WHEN OLD.is_general
BEGIN SELECT RAISE(ABORT,'immutable general'); END;
CREATE TRIGGER freeze_general BEFORE UPDATE ON channels WHEN OLD.is_general
BEGIN SELECT RAISE(ABORT,'immutable general'); END;
CREATE INDEX by_member ON channel_members(member_id,channel_id);
CREATE INDEX by_bot ON channel_bots(bot_id,channel_id);
CREATE VIEW live_invites AS
    SELECT i.* FROM invites i JOIN devices d ON d.id=i.issuer
    JOIN members m ON m.id=d.member_id
    WHERE NOT i.closed AND NOT d.revoked AND m.active AND (
        (NOT i.member_issued AND m.role IN ('owner','admin')) OR
        (i.member_issued AND (SELECT members_can_invite FROM space)=1)
    );
CREATE TRIGGER retire_demoted_invites
             AFTER UPDATE OF role ON members
             WHEN OLD.role='admin' AND NEW.role='member'
             BEGIN
                 UPDATE invites SET closed=1
                 WHERE issuer IN (SELECT id FROM devices WHERE member_id=OLD.id);
             END;
CREATE INDEX message_sizes ON messages(length(signed));
CREATE TRIGGER usage_v1_space_insert AFTER INSERT ON space
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+(26+length(CAST(NEW.name AS BLOB))); END;
CREATE TRIGGER usage_v1_space_delete AFTER DELETE ON space
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(26+length(CAST(OLD.name AS BLOB))); END;
CREATE TRIGGER usage_v1_space_update AFTER UPDATE OF name ON space
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(26+length(CAST(OLD.name AS BLOB)))+(26+length(CAST(NEW.name AS BLOB))); END;
CREATE TRIGGER usage_v1_members_insert AFTER INSERT ON members
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+(18+length(CAST(NEW.display AS BLOB))); END;
CREATE TRIGGER usage_v1_members_delete AFTER DELETE ON members
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(18+length(CAST(OLD.display AS BLOB))); END;
CREATE TRIGGER usage_v1_members_update AFTER UPDATE OF display ON members
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(18+length(CAST(OLD.display AS BLOB)))+(18+length(CAST(NEW.display AS BLOB))); END;
CREATE TRIGGER usage_v1_devices_insert AFTER INSERT ON devices
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+98; END;
CREATE TRIGGER usage_v1_devices_delete AFTER DELETE ON devices
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-98; END;
CREATE TRIGGER usage_v1_bots_insert AFTER INSERT ON bots
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+(114+length(CAST(NEW.name AS BLOB))); END;
CREATE TRIGGER usage_v1_bots_delete AFTER DELETE ON bots
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(114+length(CAST(OLD.name AS BLOB))); END;
CREATE TRIGGER usage_v1_bots_update AFTER UPDATE OF name ON bots
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(114+length(CAST(OLD.name AS BLOB)))+(114+length(CAST(NEW.name AS BLOB))); END;
CREATE TRIGGER usage_v1_channels_insert AFTER INSERT ON channels
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+(33+length(CAST(NEW.name AS BLOB))); END;
CREATE TRIGGER usage_v1_channels_delete AFTER DELETE ON channels
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(33+length(CAST(OLD.name AS BLOB))); END;
CREATE TRIGGER usage_v1_channels_update AFTER UPDATE OF name ON channels
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(33+length(CAST(OLD.name AS BLOB)))+(33+length(CAST(NEW.name AS BLOB))); END;
CREATE TRIGGER usage_v1_channel_members_insert AFTER INSERT ON channel_members
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+32; END;
CREATE TRIGGER usage_v1_channel_members_delete AFTER DELETE ON channel_members
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-32; END;
CREATE TRIGGER usage_v1_channel_bots_insert AFTER INSERT ON channel_bots
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+32; END;
CREATE TRIGGER usage_v1_channel_bots_delete AFTER DELETE ON channel_bots
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-32; END;
CREATE TRIGGER usage_v1_receipts_insert AFTER INSERT ON receipts
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+137; END;
CREATE TRIGGER usage_v1_receipts_delete AFTER DELETE ON receipts
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-137; END;
CREATE TRIGGER usage_v1_invites_insert AFTER INSERT ON invites
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+42; END;
CREATE TRIGGER usage_v1_invites_delete AFTER DELETE ON invites
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-42; END;
CREATE TRIGGER usage_v1_pending_insert AFTER INSERT ON pending
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+(98+length(CAST(NEW.display AS BLOB))); END;
CREATE TRIGGER usage_v1_pending_delete AFTER DELETE ON pending
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(98+length(CAST(OLD.display AS BLOB))); END;
CREATE TRIGGER usage_v1_pending_update AFTER UPDATE OF display ON pending
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(98+length(CAST(OLD.display AS BLOB)))+(98+length(CAST(NEW.display AS BLOB))); END;
CREATE TRIGGER usage_v1_messages_insert AFTER INSERT ON messages
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes+(169+length(CAST(NEW.signed AS BLOB))); END;
CREATE TRIGGER usage_v1_messages_delete AFTER DELETE ON messages
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(169+length(CAST(OLD.signed AS BLOB))); END;
CREATE TRIGGER usage_v1_messages_update AFTER UPDATE OF signed ON messages
             BEGIN UPDATE usage_total SET logical_bytes=logical_bytes-(169+length(CAST(OLD.signed AS BLOB)))+(169+length(CAST(NEW.signed AS BLOB))); END;
CREATE TRIGGER roster_member_insert AFTER INSERT ON members
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_member_update AFTER UPDATE OF role,active ON members
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_member_delete AFTER DELETE ON members
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_bot_insert AFTER INSERT ON bots
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_bot_update AFTER UPDATE OF enabled,owner,runner,pub ON bots
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_bot_delete AFTER DELETE ON bots
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_device_revoke AFTER UPDATE OF revoked ON devices
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_person_insert AFTER INSERT ON person_refs
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_person_update AFTER UPDATE ON person_refs
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE TRIGGER roster_person_delete AFTER DELETE ON person_refs
    BEGIN UPDATE roster_seq SET seq=seq+1; END;
CREATE INDEX devices_by_endpoint_ref ON devices(endpoint_ref) WHERE endpoint_ref IS NOT NULL;
CREATE UNIQUE INDEX person_refs_unique ON person_refs(person_ref);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('enrollment_log',1);
