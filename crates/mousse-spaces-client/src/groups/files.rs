//! Files in Group channel messages (`files-v1`): `groups.files.begin`,
//! `groups.files.part` and `groups.files.read`, and the file list a
//! `groups.send` carries. Offered only where the Group's server echoed
//! `files-v1`; otherwise each answers `update_required`.
//!
//! What this profile keeps: for each upload begun here, its Group, channel,
//! name, type, size and hash, so a send can build the signed file record
//! from upload IDs alone, including a retry after a lost reply. The rows go
//! in the transaction that saves the message's receipt: a later retry is
//! answered from that receipt, so the names are no longer needed. A draft keeps only a digest of its file list (no names), to tell
//! a true retry from another message under the same `clientMessageId`.
use super::{connect, counter, object, Profile};
use crate::{profile::fixed, Failure, Result, INVALID};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::messages::{Page, Post};
use spaces_core::{
    wire::files::{fallback_text, valid_name, valid_type, File, MessageFiles, CHUNK},
    Id,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

pub(super) const METHODS: [&str; 3] = [
    "groups.files.begin",
    "groups.files.part",
    "groups.files.read",
];

const GONE: Failure = Failure("gone");

/// Created with first use; dropped per Group by `private::forget`.
const TABLES: &str = "
CREATE TABLE IF NOT EXISTS file_uploads (
    upload BLOB PRIMARY KEY CHECK(length(upload)=16),
    scope TEXT NOT NULL,
    channel BLOB NOT NULL CHECK(length(channel)=16),
    name TEXT NOT NULL, type TEXT NOT NULL,
    size INTEGER NOT NULL CHECK(size>=0),
    sha256 BLOB NOT NULL CHECK(length(sha256)=32)
) STRICT;
CREATE TABLE IF NOT EXISTS draft_files (
    scope TEXT NOT NULL, client_id TEXT NOT NULL,
    digest BLOB NOT NULL CHECK(length(digest)=32),
    PRIMARY KEY(scope,client_id)
) STRICT;";

/// Columns added after the first test builds (never released): the signed
/// text's digest, and once acknowledged, the upload IDs the send named.
const DRAFT_COLUMNS: [(&str, &str); 2] = [
    ("text", "BLOB CHECK(text IS NULL OR length(text)=32)"),
    ("uploads", "BLOB"),
];

fn tables(db: &Connection) -> Result<()> {
    db.execute_batch(TABLES)?;
    for (column, kind) in DRAFT_COLUMNS {
        if !has_column(db, "draft_files", column)? {
            db.execute_batch(&format!(
                "ALTER TABLE draft_files ADD COLUMN {column} {kind}"
            ))?;
        }
    }
    // When it was begun or last got bytes. Rows from before have 0 and go.
    if !has_column(db, "file_uploads", "touched")? {
        db.execute_batch("ALTER TABLE file_uploads ADD COLUMN touched INTEGER NOT NULL DEFAULT 0")?;
    }
    // Names of unsent uploads go at every profile open
    // (`scrub::remove_upload_names`).
    expire(db, now_ms())
}

/// A row begun here with no progress for this long goes, as its upload
/// does on the server.
pub(super) const IDLE: u64 = 24 * 60 * 60 * 1000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn now_i64() -> i64 {
    i64::try_from(now_ms()).unwrap_or(i64::MAX)
}

/// Drop rows with no progress for [`IDLE`]. Rows of acknowledged sends are
/// already gone; these never got a message.
pub(super) fn expire(db: &Connection, now: u64) -> Result<()> {
    let cut = i64::try_from(now.saturating_sub(IDLE)).unwrap_or(i64::MAX);
    db.execute("DELETE FROM file_uploads WHERE touched<?", [cut])?;
    Ok(())
}

pub(crate) fn has_column(db: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
        params![table, column],
        |r| r.get(0),
    )?)
}

/// The signed text and whether it is the fallback line (blank text sent
/// with files): blank text with a file, and the same sentence typed out,
/// are two different messages.
fn text_digest(text: &str, fallback: bool) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"mousse-bridge-draft-text-v2")
        .chain_update([u8::from(fallback)])
        .chain_update(text)
        .finalize()
        .into()
}

fn joined(uploads: &[Id]) -> Vec<u8> {
    uploads.concat()
}

/// The tables this module keeps per Group, for `private::forget`.
pub(super) const KEPT: [&str; 2] = ["file_uploads", "draft_files"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Begin {
    group_id: String,
    channel_id: String,
    name: String,
    r#type: String,
    size: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Part {
    upload_id: String,
    offset: String,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Read {
    group_id: String,
    channel_id: String,
    message_id: String,
    index: u64,
    offset: String,
    /// Read for this bot the profile runs: the bot must be able to read the
    /// message too, as well as this device.
    #[serde(default)]
    bot_id: Option<String>,
}

fn upload_json(up: spaces_client::Upload) -> Value {
    json!({"uploadId":hex::encode(up.id),"offset":up.offset.to_string(),"complete":up.complete})
}

/// `groups.files.begin`: start or resume one file.
pub(super) async fn begin(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Begin = object(input)?;
    let channel: Id = fixed(&req.channel_id)?;
    let sha256: [u8; 32] = fixed(&req.sha256)?;
    let size = counter(&req.size)?;
    if !valid_name(&req.name) || !valid_type(&req.r#type) {
        return Err(INVALID);
    }
    let mut client = connect(&profile.groups, &req.group_id).await?;
    if !client.supports_files() {
        return Err(Failure("update_required"));
    }
    let up = client
        .file_begin(channel, &req.name, &req.r#type, size, sha256)
        .await?;
    tables(&profile.db)?;
    profile.db.execute(
        "INSERT INTO file_uploads(upload,scope,channel,name,type,size,sha256,touched)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
         ON CONFLICT(upload) DO UPDATE SET touched=excluded.touched",
        params![
            up.id,
            req.group_id,
            channel,
            req.name,
            req.r#type,
            i64::try_from(size).map_err(|_| INVALID)?,
            sha256,
            now_i64()
        ],
    )?;
    Ok(upload_json(up))
}

/// `groups.files.part`: the next bytes of an upload begun here.
pub(super) async fn part(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Part = object(input)?;
    let upload: Id = fixed(&req.upload_id)?;
    let offset = counter(&req.offset)?;
    let data = decode(&req.data).ok_or(INVALID)?;
    if data.is_empty() || data.len() > CHUNK {
        return Err(INVALID);
    }
    tables(&profile.db)?;
    let scope: Option<String> = profile
        .db
        .query_row(
            "SELECT scope FROM file_uploads WHERE upload=?",
            [upload],
            |r| r.get(0),
        )
        .optional()?;
    let scope = scope.ok_or(GONE)?;
    profile.db.execute(
        "UPDATE file_uploads SET touched=? WHERE upload=?",
        params![now_i64(), upload],
    )?;
    let mut client = connect(&profile.groups, &scope).await?;
    if !client.supports_files() {
        return Err(Failure("update_required"));
    }
    Ok(upload_json(client.file_part(upload, offset, &data).await?))
}

/// Download checks kept in memory: the running hash of each file being read
/// in order, and the signed hashes of the files.
#[derive(Default)]
pub(crate) struct FileChecks {
    reads: HashMap<ReadKey, (u64, Sha256)>,
    pub(super) signed: SignedFiles,
}

/// The signed hashes of the files of every message given out here, also by a
/// watch.
#[derive(Clone, Default)]
pub(crate) struct SignedFiles(Arc<Mutex<Hashes>>);
type Hashes = HashMap<(String, Id), Vec<[u8; 32]>>;

/// Group handle, message, file index and the bot read for, if any.
type ReadKey = (String, Id, u64, Option<Id>);
/// Reads in progress kept at once; more start over from the beginning.
const READS: usize = 64;
/// Messages whose signed hashes are kept at once.
const SIGNED: usize = 4096;

impl SignedFiles {
    fn lock(&self) -> MutexGuard<'_, Hashes> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep those of a verified message, and of the answer chosen under it.
    pub(super) fn remember(&self, scope: &str, post: &Post) {
        if let Some(record) = post.said.as_ref().ok().and_then(|said| said.files.as_ref()) {
            let mut signed = self.lock();
            if signed.len() >= SIGNED {
                signed.clear();
            }
            signed.insert(
                (scope.to_owned(), post.id()),
                record.files.iter().map(|f| f.sha256).collect(),
            );
        }
        if let Some(reply) = post.answer.as_ref().and_then(|a| a.reply.as_deref()) {
            self.remember(scope, reply);
        }
    }

    pub(super) fn remember_page(&self, scope: &str, page: &Page) {
        let parents = page
            .parents
            .iter()
            .filter_map(|(_, parent)| parent.as_ref());
        for post in page.posts.iter().chain(parents) {
            self.remember(scope, post);
        }
    }

    pub(super) fn hash(&self, scope: &str, message: Id, index: u64) -> Option<[u8; 32]> {
        let signed = self.lock();
        let files = signed.get(&(scope.to_owned(), message))?;
        files.get(usize::try_from(index).ok()?).copied()
    }
}

/// One piece of a file, read by this device or, with `bot`, by that bot.
#[allow(clippy::too_many_arguments)]
async fn piece(
    profile: &mut Profile,
    scope: &str,
    channel: Id,
    message: Id,
    index: u64,
    offset: u64,
    bot: Option<Id>,
) -> Result<spaces_client::FileBytes> {
    let mut client = connect(&profile.groups, scope).await?;
    if !client.supports_files() {
        return Err(Failure("update_required"));
    }
    Ok(match bot {
        // This device reads it; the server checks the channel, the message
        // and the retention floor.
        None => client.file_read(channel, message, index, offset).await?,
        Some(bot) => {
            // This device's own access to the channel, then the bot's read,
            // which the server serves only for a message that mentions it.
            client.channel_state(channel).await?;
            drop(client);
            super::bots::file_read(profile, scope, bot, channel, message, index, offset).await?
        }
    })
}

/// `groups.files.read`: bytes of one file of one message. The bridge hashes
/// what it reads; the last piece goes out only once the whole file matches
/// its SHA-256 (the signed one, when this bridge served its record), else
/// `invalid_request`.
pub(super) async fn read(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Read = object(input)?;
    let channel: Id = fixed(&req.channel_id)?;
    let message: Id = fixed(&req.message_id)?;
    let offset = counter(&req.offset)?;
    let bot = req.bot_id.as_deref().map(fixed::<16>).transpose()?;
    let scope = req.group_id.clone();
    let out = piece(profile, &scope, channel, message, req.index, offset, bot).await?;
    let signed = profile.file_checks.signed.hash(&scope, message, req.index);
    if signed.is_some_and(|signed| signed != out.sha256) {
        return Err(INVALID);
    }
    let key = (scope.clone(), message, req.index, bot);
    let running = profile.file_checks.reads.remove(&key);
    let mut hash = if offset == 0 {
        Some(Sha256::new())
    } else {
        running.filter(|(next, _)| *next == offset).map(|(_, h)| h)
    };
    if out.more {
        if let Some(mut h) = hash.take() {
            h.update(&out.data);
            let reads = &mut profile.file_checks.reads;
            if reads.len() >= READS {
                reads.clear();
            }
            reads.insert(key, (offset + out.data.len() as u64, h));
        }
    } else {
        // The last piece: with no running hash (another order, or a
        // restart), read what came before again.
        let mut h = match hash {
            Some(h) => h,
            None => {
                let mut h = Sha256::new();
                let mut at = 0;
                while at < offset {
                    let earlier =
                        piece(profile, &scope, channel, message, req.index, at, bot).await?;
                    if earlier.data.is_empty() || earlier.sha256 != out.sha256 {
                        return Err(INVALID);
                    }
                    let end = (at + earlier.data.len() as u64).min(offset);
                    h.update(&earlier.data[..usize::try_from(end - at).map_err(|_| INVALID)?]);
                    at = end;
                }
                h
            }
        };
        h.update(&out.data);
        if <[u8; 32]>::from(h.finalize()) != signed.unwrap_or(out.sha256) {
            return Err(INVALID);
        }
    }
    Ok(
        json!({"offset":out.offset.to_string(),"size":out.size.to_string(),
        "sha256":hex::encode(out.sha256),"data":encode(&out.data),"more":out.more}),
    )
}

/// `files` and, when the text is the fallback line, `fallback` on a message
/// or a question of `groups.bots.mentions`. The record
/// was verified against its message, names included (no path, no control
/// character), when the row was read.
pub(super) fn annotate(message: &mut Value, files: Option<&MessageFiles>) {
    let Some(record) = files else {
        return;
    };
    message["files"] = Value::Array(
        record
            .files
            .iter()
            .enumerate()
            .map(|(index, f)| {
                json!({"index":index,"name":f.name,"type":f.r#type,"size":f.size.to_string(),
                    "sha256":hex::encode(f.sha256)})
            })
            .collect(),
    );
    if record.fallback {
        message["fallback"] = json!(true);
    }
}

/// The files of a send, from uploads begun here in this Group and channel,
/// in order. `None` when the send has none.
pub(super) struct SendFiles {
    pub uploads: Vec<Id>,
    pub files: Vec<File>,
    /// The person wrote no text: the message carries the fallback line.
    pub fallback: bool,
}

impl SendFiles {
    pub(super) fn of(
        db: &Connection,
        scope: &str,
        channel: Id,
        raw: &[String],
        text: &str,
    ) -> Result<Option<Self>> {
        if raw.is_empty() {
            return Ok(None);
        }
        tables(db)?;
        let mut uploads = Vec::with_capacity(raw.len());
        let mut files = Vec::with_capacity(raw.len());
        for entry in raw {
            // The same upload may be named again: the same file attached
            // twice. A resumed upload always has this name and type.
            let id: Id = fixed(entry)?;
            let file = db
                .query_row(
                    "SELECT name,type,size,sha256 FROM file_uploads
                     WHERE upload=? AND scope=? AND channel=?",
                    params![id, scope, channel],
                    |r| {
                        Ok(File {
                            name: r.get(0)?,
                            r#type: r.get(1)?,
                            size: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(u64::MAX),
                            sha256: r.get(3)?,
                        })
                    },
                )
                .optional()?;
            files.push(file.ok_or(INVALID)?);
            uploads.push(id);
        }
        Ok(Some(Self {
            uploads,
            files,
            fallback: text.trim().is_empty(),
        }))
    }

    /// The text the message signs.
    pub(super) fn text(&self, text: &str) -> String {
        if self.fallback {
            fallback_text(self.files.len())
        } else {
            text.into()
        }
    }

    /// What a retry must match: each file's name, type, size and hash in
    /// order, and the fallback flag. Never the upload IDs.
    fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new().chain_update(b"mousse-bridge-draft-files-v1");
        h.update([u8::from(self.fallback)]);
        for f in &self.files {
            for part in [f.name.as_bytes(), f.r#type.as_bytes()] {
                h.update((part.len() as u64).to_be_bytes());
                h.update(part);
            }
            h.update(f.size.to_be_bytes());
            h.update(f.sha256);
        }
        h.finalize().into()
    }
}

/// Save a new draft's file list and the text it signs, beside its outline.
pub(super) fn save(
    db: &Connection,
    scope: &str,
    token: &str,
    files: Option<&SendFiles>,
    text: &str,
) -> Result<()> {
    if let Some(files) = files {
        tables(db)?;
        db.execute(
            "INSERT INTO draft_files(scope,client_id,digest,text) VALUES(?,?,?,?)",
            params![
                scope,
                token,
                files.digest(),
                text_digest(text, files.fallback)
            ],
        )?;
    }
    Ok(())
}

/// In the transaction that saves the receipt: keep which uploads the send
/// named, and drop their names. A later retry is answered from the receipt.
pub(super) fn acknowledged(
    db: &Connection,
    scope: &str,
    token: &str,
    files: &SendFiles,
) -> Result<()> {
    tables(db)?;
    db.execute(
        "UPDATE draft_files SET uploads=? WHERE scope=? AND client_id=?",
        params![joined(&files.uploads), scope, token],
    )?;
    for id in &files.uploads {
        db.execute("DELETE FROM file_uploads WHERE upload=?", [id])?;
    }
    Ok(())
}

/// Whether a retry of an acknowledged file send is that send: the same
/// text, and either the very upload IDs it named or, after a restart, new
/// uploads begun here for the same file list. Reads only `client.sqlite`.
pub(super) fn same_acknowledged(
    db: &Connection,
    scope: &str,
    token: &str,
    channel: Id,
    raw: &[String],
    text: &str,
) -> Result<bool> {
    if raw.is_empty() || !same_table(db)? {
        return Ok(false);
    }
    tables(db)?;
    let stored = db
        .query_row(
            "SELECT digest,text,uploads FROM draft_files WHERE scope=? AND client_id=?",
            params![scope, token],
            |r| {
                Ok((
                    r.get::<_, [u8; 32]>(0)?,
                    r.get::<_, Option<[u8; 32]>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((digest, signed_text, uploads)) = stored else {
        return Ok(false);
    };
    let fallback = text.trim().is_empty();
    let effective = if fallback {
        fallback_text(raw.len())
    } else {
        text.to_owned()
    };
    if signed_text.is_some_and(|t| t != text_digest(&effective, fallback)) {
        return Ok(false);
    }
    let ids = raw
        .iter()
        .map(|entry| fixed::<16>(entry))
        .collect::<Result<Vec<Id>>>()?;
    if uploads.as_deref() == Some(&joined(&ids)[..]) {
        return Ok(true);
    }
    // New uploads after a restart: the same file list.
    match SendFiles::of(db, scope, channel, raw, text) {
        Ok(Some(files)) => Ok(files.digest() == digest),
        Ok(None) | Err(INVALID) => Ok(false),
        Err(e) => Err(e),
    }
}

/// After a retry of an acknowledged send is answered: drop the names of
/// the uploads it named, which a restart may have begun anew.
pub(super) fn drop_names(db: &Connection, scope: &str, raw: &[String]) -> Result<()> {
    tables(db)?;
    for entry in raw {
        let id: Id = fixed(entry)?;
        db.execute(
            "DELETE FROM file_uploads WHERE upload=? AND scope=?",
            params![id, scope],
        )?;
    }
    Ok(())
}

/// Whether a retry carries the same file list (or none) as its draft.
pub(super) fn same(
    db: &Connection,
    scope: &str,
    token: &str,
    files: Option<&SendFiles>,
) -> Result<bool> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='draft_files')",
        [],
        |r| r.get(0),
    )?;
    let stored: Option<[u8; 32]> = if exists {
        db.query_row(
            "SELECT digest FROM draft_files WHERE scope=? AND client_id=?",
            params![scope, token],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    Ok(stored == files.map(SendFiles::digest))
}

/// Forget a draft's file list when its draft goes.
pub(super) fn forget_draft(db: &Connection, scope: &str, token: &str) -> Result<()> {
    if same_table(db)? {
        db.execute(
            "DELETE FROM draft_files WHERE scope=? AND client_id=?",
            params![scope, token],
        )?;
    }
    Ok(())
}

fn same_table(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='draft_files')",
        [],
        |r| r.get(0),
    )?)
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
pub(super) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Strict standard base64: padded, no whitespace, canonical last bits.
pub(super) fn decode(s: &str) -> Option<Vec<u8>> {
    let raw = s.as_bytes();
    if !raw.len().is_multiple_of(4) {
        return None;
    }
    let value = |c: u8| ALPHABET.iter().position(|a| *a == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(raw.len() / 4 * 3);
    for (i, quad) in raw.chunks(4).enumerate() {
        let last = i == raw.len() / 4 - 1;
        let pad = quad.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (j, c) in quad.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { value(*c)? };
            n = (n << 6) | v;
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let keep = 3 - pad;
        // The bits under the padding must be zero (one encoding per input).
        if bytes[keep..].iter().any(|b| *b != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_idle_for_a_day_goes_and_a_fresh_one_stays() {
        let db = Connection::open_in_memory().unwrap();
        tables(&db).unwrap();
        let now = now_ms();
        for (id, touched) in [(1u8, now - IDLE - 1), (2, now - IDLE + 60_000)] {
            db.execute(
                "INSERT INTO file_uploads(upload,scope,channel,name,type,size,sha256,touched)
                 VALUES(?,'g',?,'n.png','image/png',1,?,?)",
                params![[id; 16], [0u8; 16], [0u8; 32], touched as i64],
            )
            .unwrap();
        }
        expire(&db, now).unwrap();
        let left: Vec<Vec<u8>> = db
            .prepare("SELECT upload FROM file_uploads")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(left, [vec![2u8; 16]]);
    }

    #[test]
    fn base64_round_trips_and_refuses_anything_not_canonical() {
        for len in 0..10 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
            assert_eq!(decode(&encode(&bytes)).unwrap(), bytes);
        }
        assert_eq!(encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode(b"fo"), "Zm8=");
        for bad in ["Zm8", "Zm9=", "Z===", "Zm8=Zm8=", "Zm 8", "Zm8-"] {
            assert!(decode(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_retry_matches_on_the_file_list_never_the_upload_ids() {
        let file = |name: &str| File {
            name: name.into(),
            r#type: "image/png".into(),
            size: 1,
            sha256: [1; 32],
        };
        let of = |uploads: Vec<Id>, files: Vec<File>, fallback| SendFiles {
            uploads,
            files,
            fallback,
        };
        let a = of(vec![[1; 16]], vec![file("a.png")], false);
        assert_eq!(
            a.digest(),
            of(vec![[2; 16]], vec![file("a.png")], false).digest()
        );
        assert_ne!(
            a.digest(),
            of(vec![[1; 16]], vec![file("b.png")], false).digest()
        );
        assert_ne!(
            a.digest(),
            of(vec![[1; 16]], vec![file("a.png")], true).digest()
        );
        assert_eq!(a.text("hi"), "hi");
        assert_eq!(
            of(vec![], vec![file("a"), file("b")], true).text(""),
            "Sent 2 files. Update Mousse to see them."
        );
    }
}
