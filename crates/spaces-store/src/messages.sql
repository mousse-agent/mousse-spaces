-- Messages, everything that can stand beside one, and the members' pictures.
-- Run once per Group file, when it is created or upgraded (`upgrade.rs`), so no
-- other code has to ask whether a table is there. The first tables may exist in an older file.

-- A row is also the message's receipt: ID, number and digest stay as long as
-- the message. The file-wide row number never leaves the database.
CREATE TABLE IF NOT EXISTS messages (
    file_seq INTEGER PRIMARY KEY,
    id BLOB NOT NULL UNIQUE CHECK(length(id)=16),
    channel BLOB NOT NULL REFERENCES channels(id),
    seq INTEGER NOT NULL CHECK(seq>0),
    member BLOB NOT NULL REFERENCES members(id),
    author BLOB NOT NULL REFERENCES devices(pub),
    -- One zero byte once the first words are gone: edited or removed.
    signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 16896),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    committed INTEGER NOT NULL CHECK(committed>=0),
    -- The message this one replies to, which may have expired since, and
    -- whether the reply stands in the main list too.
    parent BLOB CHECK(parent IS NULL OR length(parent)=16),
    also INTEGER NOT NULL DEFAULT 0 CHECK(also IN (0,1) AND (NOT also OR parent IS NOT NULL)),
    removed INTEGER NOT NULL DEFAULT 0 CHECK(removed IN (0,1)),
    -- When anything about it last changed, by its channel's clock. 0: not
    -- since the Group file was upgraded.
    clock INTEGER NOT NULL DEFAULT 0 CHECK(clock>=0),
    UNIQUE(channel,seq)
) STRICT;
CREATE INDEX message_replies ON messages(parent,seq) WHERE parent IS NOT NULL;
CREATE INDEX message_clock ON messages(channel,clock);

-- The last clock given out in a channel. It only grows.
CREATE TABLE channel_clock (
    channel BLOB PRIMARY KEY REFERENCES channels(id),
    clock INTEGER NOT NULL CHECK(clock>0)
) STRICT;
-- Who gave out the clocks from this one on: the random name of one opening of
-- the file (`stream.rs`).
CREATE TABLE channel_runs (
    channel BLOB NOT NULL REFERENCES channels(id),
    run BLOB NOT NULL CHECK(length(run)=16),
    clock INTEGER NOT NULL CHECK(clock>0),
    PRIMARY KEY(channel,clock),
    UNIQUE(channel,run)
) STRICT, WITHOUT ROWID;

-- The same for the numbers of the questions to bots (`mentions`). `n` counts
-- the runs without a gap. The first stands for all from before the update.
CREATE TABLE mention_runs (
    n INTEGER PRIMARY KEY,
    run BLOB NOT NULL UNIQUE CHECK(length(run)=16),
    seq INTEGER NOT NULL CHECK(seq>0)
) STRICT;
INSERT INTO mention_runs VALUES(1,zeroblob(16),1);

-- What retention deleted: the last number, and each message's receipt.
CREATE TABLE IF NOT EXISTS channel_floor (
    channel BLOB PRIMARY KEY REFERENCES channels(id),
    seq INTEGER NOT NULL CHECK(seq>0)
) STRICT;
CREATE TABLE IF NOT EXISTS purged_messages (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    channel BLOB NOT NULL REFERENCES channels(id),
    seq INTEGER NOT NULL CHECK(seq>0),
    author BLOB NOT NULL,
    digest BLOB NOT NULL CHECK(length(digest)=32),
    committed INTEGER NOT NULL
) STRICT;

-- How far a person has read in a list, on all their devices (`read_state.rs`):
-- a channel's main list (`parent` empty), or the replies to one message. A
-- place that moves gets a new row, so `moved` tells the newer ones.
CREATE TABLE read_places (
    moved INTEGER PRIMARY KEY AUTOINCREMENT,
    member BLOB NOT NULL REFERENCES members(id),
    channel BLOB NOT NULL REFERENCES channels(id),
    parent BLOB NOT NULL CHECK(length(parent) IN (0,16)),
    seq INTEGER NOT NULL CHECK(seq>=0),
    -- Replies above this number count as unread for them. NULL: none do.
    follows INTEGER CHECK(follows IS NULL OR (follows>=0 AND length(parent)=16)),
    UNIQUE(channel,parent,member)
) STRICT;
CREATE INDEX read_moves ON read_places(member,channel,moved);

-- The identity of a message with more than its signed record (`identity.rs`).
-- Stays when the message goes.
CREATE TABLE IF NOT EXISTS message_identity (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    identity BLOB NOT NULL CHECK(length(identity)=32),
    extended INTEGER NOT NULL CHECK(extended=1)
) STRICT;

-- The signed records beside a message: annotation, more mentions, context.
CREATE TABLE IF NOT EXISTS message_meta (
    message BLOB PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    bot BLOB REFERENCES bots(id),
    signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 1024)
) STRICT;
CREATE TABLE IF NOT EXISTS message_mentions (
    message BLOB PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    signed BLOB NOT NULL
) STRICT;
CREATE TABLE message_contexts (
    message BLOB PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    signed BLOB NOT NULL
) STRICT;

-- Whom a message asks (`bots.rs`): each bot at most once under one question,
-- the person's message (`root`) that a chain of bots began with. A row stays
-- when the message is removed, so nobody is asked twice.
CREATE TABLE mentions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    message BLOB NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    bot BLOB NOT NULL REFERENCES bots(id),
    root BLOB NOT NULL CHECK(length(root)=16),
    -- The bot whose reply this is, or NULL when the root itself asks.
    caller BLOB CHECK((caller IS NULL)=(root=message)),
    -- An edit took this bot out, for good.
    dropped INTEGER NOT NULL DEFAULT 0 CHECK(dropped IN (0,1)),
    -- The version of the root's words that last passed the check before an act
    -- outside, empty for the first ones.
    passed BLOB CHECK(passed IS NULL OR length(passed) IN (0,16)),
    -- The first message of the bot's answer.
    answer BLOB CHECK(answer IS NULL OR length(answer)=16),
    UNIQUE(root,bot),
    UNIQUE(message,bot)
) STRICT;
CREATE INDEX mentions_of ON mentions(bot);
-- What a bot's message answers, and whether the root's words were others by
-- then, or are by now.
CREATE TABLE message_questions (
    message BLOB PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    question BLOB NOT NULL CHECK(length(question)=16),
    root BLOB NOT NULL CHECK(length(root)=16),
    changed INTEGER NOT NULL CHECK(changed IN (0,1))
) STRICT;
CREATE INDEX message_answered ON message_questions(root);
CREATE TABLE IF NOT EXISTS bot_receipts (
    message BLOB PRIMARY KEY CHECK(length(message)=16),
    bot BLOB NOT NULL REFERENCES bots(id),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    seq INTEGER NOT NULL CHECK(seq>0),
    committed INTEGER NOT NULL CHECK(committed>=0)
) STRICT;

-- Uploads, and what of them belongs to a message (`message_files.rs`,
-- `message_body.rs`).
CREATE TABLE IF NOT EXISTS file_uploads (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    member BLOB NOT NULL CHECK(length(member)=16),
    device BLOB CHECK(device IS NULL OR length(device)=16),
    channel BLOB NOT NULL CHECK(length(channel)=16),
    sha256 BLOB NOT NULL CHECK(length(sha256)=32),
    size INTEGER NOT NULL CHECK(size>=0),
    name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 255),
    type TEXT NOT NULL CHECK(length(CAST(type AS BLOB)) BETWEEN 3 AND 127),
    received INTEGER NOT NULL CHECK(received BETWEEN 0 AND size),
    touched INTEGER NOT NULL CHECK(touched>=0),
    message BLOB CHECK(message IS NULL OR length(message)=16),
    idx INTEGER CHECK((message IS NULL)=(idx IS NULL) AND (idx IS NULL OR idx>=0)),
    UNIQUE(message,idx)
) STRICT;
CREATE INDEX IF NOT EXISTS file_uploads_resume
    ON file_uploads(member,channel,sha256,size) WHERE message IS NULL;
CREATE INDEX IF NOT EXISTS file_uploads_idle ON file_uploads(touched) WHERE message IS NULL;
CREATE TABLE IF NOT EXISTS file_chunks (
    upload BLOB NOT NULL CHECK(length(upload)=16),
    start INTEGER NOT NULL CHECK(start>=0),
    bytes BLOB NOT NULL CHECK(length(bytes) BETWEEN 1 AND 131072),
    PRIMARY KEY(upload,start)
) STRICT;
CREATE TABLE IF NOT EXISTS message_files (
    message BLOB PRIMARY KEY CHECK(length(message)=16),
    signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 163840)
) STRICT;
CREATE TABLE IF NOT EXISTS message_bodies (
    message BLOB PRIMARY KEY CHECK(length(message)=16),
    signed BLOB NOT NULL CHECK(length(signed) BETWEEN 1 AND 4096),
    upload BLOB NOT NULL CHECK(length(upload)=16)
) STRICT;

-- Reactions (`reactions.rs`): a row for each emoji of each person.
CREATE TABLE reactions (
    message_id BLOB NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    member_id BLOB NOT NULL REFERENCES members(id),
    emoji TEXT NOT NULL CHECK(length(CAST(emoji AS BLOB)) BETWEEN 1 AND 32),
    at INTEGER NOT NULL CHECK(at>=0),
    PRIMARY KEY(message_id,member_id,emoji)
) STRICT;
CREATE INDEX reactions_by_member ON reactions(member_id);

-- Every change of a message (`changes.rs`): its receipt, which stays as long
-- as the message, and for the newest of its class what it says.
CREATE TABLE message_changes (
    id BLOB PRIMARY KEY CHECK(length(id)=16),
    message BLOB NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    class INTEGER NOT NULL CHECK(class BETWEEN 1 AND 3),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    committed INTEGER NOT NULL CHECK(committed>=0),
    -- The newest of its class only: the signed header, the words unless they
    -- are an upload of the message, and the reply a chosen answer names.
    signed BLOB,
    words BLOB CHECK(words IS NULL OR signed IS NOT NULL),
    reply BLOB CHECK(reply IS NULL OR (signed IS NOT NULL AND length(reply)=16))
) STRICT;
CREATE UNIQUE INDEX message_state ON message_changes(message,class) WHERE signed IS NOT NULL;
CREATE INDEX message_changes_of ON message_changes(message);
CREATE INDEX message_answers ON message_changes(reply) WHERE reply IS NOT NULL;

-- The one picture of a person who has one (`pictures.rs`).
CREATE TABLE member_pictures (
    member BLOB PRIMARY KEY REFERENCES members(id),
    fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
    follows BLOB CHECK(follows IS NULL OR length(follows)=32),
    bytes BLOB NOT NULL
) STRICT;
