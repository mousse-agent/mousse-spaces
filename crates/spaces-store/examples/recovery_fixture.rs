//! A recovery fixture for hosts that upgrade or roll back a Spaces node.
//! Test-only: it is not part of the server binary, and writes only synthetic
//! members, keys and messages into a folder it is given.
//!
//! ```text
//! recovery_fixture seed ROOT 84|85    # a Group with history, roles and a right
//! recovery_fixture verify ROOT 84|85  # reopen it and check it; run on a copy
//! ```
//!
//! The number is the file's `user_version`: 85 with limits of a host. A Group
//! that this seeded before replies and changes, as 4 or 5, is verified too,
//! once the server of this build opened it.
//!
//! `seed` writes ROOT/store, ROOT/owner.key (32 raw bytes, as `mousse-spaces
//! keygen`), ROOT/group (hex), ROOT/actors/*.key and ROOT/pending-reply.
//! `verify` prints `ok`, or `fail <check>` and exits 1. Neither prints keys,
//! texts or IDs. An engine without rights must refuse the seeded Group:
//! `mousse-spaces ROOT/store ROOT/owner.key $(cat ROOT/group) show`.

use spaces_core::{
    rights::AnswerRight,
    wire::{
        bots::{Ask, Reply},
        messages::{Content, List, ROOM},
        Challenge, Frame, Login, Message, Meta, Proof,
    },
    Command, Id,
};
use spaces_store::{BotSession, Extra, GroupLimits, Service, SoftwareKey};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HISTORY: Id = [1; 16];
const ASK_JO: Id = [2; 16];
const ASK_KIM: Id = [3; 16];
const REPLY_JO: Id = [4; 16];
const REPLY_KIM: Id = [5; 16];
const PENDING: Id = [6; 16];
const OPS: Id = [30; 16];
const OP_REVOKE: Id = [44; 16];

type Fail = &'static str;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let run = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["seed", root, v @ ("84" | "85")] => {
            seed(Path::new(root), v == "85").map(|()| format!("seeded {v}"))
        }
        ["verify", root, v @ ("84" | "85")] => {
            verify(Path::new(root), v.parse().unwrap()).map(|()| "ok".into())
        }
        _ => {
            eprintln!("usage: recovery_fixture seed|verify ROOT 84|85");
            return ExitCode::from(2);
        }
    };
    match run {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(check) => {
            println!("fail {check}");
            ExitCode::FAILURE
        }
    }
}

fn fresh_key() -> Result<SoftwareKey, Fail> {
    loop {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| "random")?;
        if let Ok(key) = SoftwareKey::from_secret_bytes(&bytes) {
            return Ok(key);
        }
    }
}

fn write_key(path: &Path, key: &SoftwareKey) -> Result<(), Fail> {
    std::fs::write(path, *key.secret_bytes()).map_err(|_| "write")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "write")?;
    }
    Ok(())
}

fn read_key(path: &Path) -> Result<SoftwareKey, Fail> {
    let bytes: [u8; 32] = std::fs::read(path)
        .map_err(|_| "read")?
        .try_into()
        .map_err(|_| "read")?;
    SoftwareKey::from_secret_bytes(&bytes).map_err(|_| "read")
}

fn bot_proof(group: Id, key: &SoftwareKey) -> Result<Proof, Fail> {
    let now = spaces_client_now();
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: now + 60_000,
    };
    let id = [3; 16];
    let frame = Frame {
        kind: Login::Bot.request_kind().into(),
        id,
        group: Some(group),
        body: Login::Bot.body(&challenge, Some(group), id, key),
    };
    Proof::verify(&frame, challenge, now).map_err(|_| "login")
}

/// Whether the person who asked `bot` in message `id` may.
fn may_ask(bot: &BotSession<'_>, id: Id) -> Option<bool> {
    let ask = Ask {
        after: Default::default(),
        limit: 12,
        bots: false,
        start: None,
    };
    let rows = bot.feed(&ask, ROOM, spaces_client_now()).ok()?.rows;
    Some(rows.iter().find(|m| m.question.id == id)?.allowed)
}

/// Send the bot's answer to message `question`.
fn answer(
    bot: &BotSession<'_>,
    raw: &[u8],
    meta: &[u8],
    question: Id,
) -> spaces_store::Result<spaces_store::Ack> {
    let reply = Reply {
        question,
        ..Reply::default()
    };
    bot.send(
        raw,
        meta,
        Extra::default(),
        &reply,
        None,
        spaces_client_now(),
    )
}

fn spaces_client_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

struct Paths {
    store: PathBuf,
    root: PathBuf,
}

impl Paths {
    fn new(root: &Path) -> Self {
        Self {
            store: root.join("store"),
            root: root.to_path_buf(),
        }
    }
    fn actor(&self, name: &str) -> PathBuf {
        self.root.join("actors").join(format!("{name}.key"))
    }
}

fn message(group: Id, channel: Id, id: Id, member: Id, key: &SoftwareKey, text: &str) -> Message {
    Message {
        group,
        channel,
        id,
        member,
        author: key.public_key(),
        created: spaces_client_now(),
        text: text.into(),
    }
}

fn signed(
    m: &Message,
    key: &SoftwareKey,
    mentions: Vec<Id>,
    bot: Option<Id>,
) -> Result<(Vec<u8>, Vec<u8>), Fail> {
    let raw = m.signed(key).map_err(|_| "sign")?;
    let meta = Meta::for_message(&raw, mentions, bot)
        .map_err(|_| "sign")?
        .signed_with(key)
        .map_err(|_| "sign")?;
    Ok((raw, meta))
}

fn seed(root: &Path, limits: bool) -> Result<(), Fail> {
    if root.exists()
        && std::fs::read_dir(root)
            .map_err(|_| "root")?
            .next()
            .is_some()
    {
        return Err("root not empty");
    }
    let p = Paths::new(root);
    std::fs::create_dir_all(root.join("actors")).map_err(|_| "write")?;
    std::fs::create_dir_all(&p.store).map_err(|_| "write")?;
    let (owner, jo_key, kim_key, helper_key) =
        (fresh_key()?, fresh_key()?, fresh_key()?, fresh_key()?);
    write_key(&root.join("owner.key"), &owner)?;
    write_key(&p.actor("jo"), &jo_key)?;
    write_key(&p.actor("kim"), &kim_key)?;
    write_key(&p.actor("helper"), &helper_key)?;

    let mut store = Service::open(&p.store).map_err(|_| "open")?;
    let g = store
        .create(&owner, [7; 16], "Fixture", "Mina")
        .map_err(|_| "create")?;
    std::fs::write(root.join("group"), hex::encode(g.group)).map_err(|_| "write")?;
    let mina = store.session(g.group, &owner).map_err(|_| "session")?;
    let rev = || mina.view().map(|v| v.revision).map_err(|_| "view");
    let apply = |op: u8, c: Command| -> Result<Id, Fail> {
        mina.apply([op; 16], rev()?, c)
            .map(|r| r.id)
            .map_err(|_| "apply")
    };
    let jo = apply(
        10,
        Command::Admit {
            display: "Jo".into(),
            key: jo_key.public_key(),
            admin: false,
        },
    )?;
    let kim = apply(
        11,
        Command::Admit {
            display: "Kim".into(),
            key: kim_key.public_key(),
            admin: false,
        },
    )?;
    let helper = apply(
        12,
        Command::RegisterBot {
            name: "Helper".into(),
            key: helper_key.public_key(),
        },
    )?;

    // History, then each member asks Helper.
    let m = message(
        g.group,
        g.general,
        HISTORY,
        g.owner,
        &owner,
        "Fixture history",
    );
    mina.send(&m.signed(&owner).map_err(|_| "sign")?, spaces_client_now())
        .map_err(|_| "send")?;
    for (id, member, key, name) in [(ASK_JO, jo, &jo_key, "Jo"), (ASK_KIM, kim, &kim_key, "Kim")] {
        let m = message(g.group, g.general, id, member, key, &format!("{name} asks"));
        let (raw, meta) = signed(&m, key, vec![helper], None)?;
        let session = store.session(g.group, key).map_err(|_| "session")?;
        session
            .send_with(&raw, Some(&meta), spaces_client_now())
            .map_err(|_| "send")?;
    }
    if limits {
        let generous = GroupLimits {
            version: 1,
            max_people: 100,
            max_bytes: 64 << 20,
            read_only: false,
        };
        store.set_limits(g.group, generous).map_err(|_| "limits")?;
    }
    let mina = store.session(g.group, &owner).map_err(|_| "session")?;
    let rev = || mina.view().map(|v| v.revision).map_err(|_| "view");
    let apply = |op: Id, c: Command| -> Result<u64, Fail> {
        mina.apply(op, rev()?, c)
            .map(|r| r.revision)
            .map_err(|_| "apply")
    };
    apply(
        [20; 16],
        Command::SaveRole {
            role: OPS,
            name: "Ops".into(),
            members: vec![jo, kim],
        },
    )?;
    apply(
        [21; 16],
        Command::SetAnswerRight {
            bot: helper,
            right: AnswerRight {
                everyone: false,
                roles: vec![OPS],
                people: vec![],
            },
        },
    )?;

    // While Kim is still in Ops, Helper prepares an answer to Kim, which is
    // never sent. Kim may ask now, so it would have committed.
    let bot = store
        .bot(&bot_proof(g.group, &helper_key)?)
        .map_err(|_| "login")?;
    if may_ask(&bot, ASK_KIM) != Some(true) {
        return Err("seed");
    }
    let m = message(
        g.group,
        g.general,
        PENDING,
        g.owner,
        &helper_key,
        "Pending answer",
    );
    let (raw, meta) = signed(&m, &helper_key, vec![], Some(helper))?;
    let mut record = (raw.len() as u32).to_be_bytes().to_vec();
    record.extend_from_slice(&raw);
    record.extend_from_slice(&meta);
    std::fs::write(root.join("pending-reply"), record).map_err(|_| "write")?;

    // Then Kim leaves Ops; the revision it was made at is kept for the replay check.
    let before = rev()?;
    apply(
        OP_REVOKE,
        Command::SaveRole {
            role: OPS,
            name: "Ops".into(),
            members: vec![jo],
        },
    )?;
    std::fs::write(root.join("replay"), before.to_string()).map_err(|_| "write")?;
    Ok(())
}

fn verify(root: &Path, version: i64) -> Result<(), Fail> {
    let p = Paths::new(root);
    let owner = read_key(&root.join("owner.key"))?;
    let helper_key = read_key(&p.actor("helper"))?;
    let group: Id = hex::decode(
        std::fs::read_to_string(root.join("group"))
            .map_err(|_| "read")?
            .trim(),
    )
    .map_err(|_| "read")?
    .try_into()
    .map_err(|_| "read")?;
    let file = p
        .store
        .join("spaces")
        .join(hex::encode(group))
        .join("space.sqlite");
    {
        let db = rusqlite::Connection::open_with_flags(
            &file,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|_| "version")?;
        let found: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|_| "version")?;
        if found != version {
            return Err("version");
        }
    }
    let store = Service::open(&p.store).map_err(|_| "open")?;
    let mina = store.session(group, &owner).map_err(|_| "open")?;
    let view = mina.view().map_err(|_| "open")?;
    let general = view
        .channels
        .iter()
        .find(|c| c.name == "general")
        .ok_or("history")?
        .id;
    let roster = view.people.ok_or("history")?;
    let member = |name: &str| {
        roster
            .members
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.id)
            .ok_or("history")
    };
    let (jo, kim) = (member("Jo")?, member("Kim")?);
    let helper = roster
        .bots
        .iter()
        .find(|b| b.name == "Helper")
        .map(|b| b.id)
        .ok_or("history")?;

    // 2. History.
    let page = mina
        .listing(&List::newest(general, 12), ROOM, spaces_client_now())
        .map_err(|_| "history")?;
    let ids: Vec<(Id, Id)> = page
        .messages
        .iter()
        .filter_map(|m| match &m.content {
            Content::Sent { signed, .. } => Message::verify(signed).ok(),
            _ => None,
        })
        .map(|(m, _)| (m.id, m.member))
        .collect();
    for want in [(HISTORY, roster.me), (ASK_JO, jo), (ASK_KIM, kim)] {
        if !ids.contains(&want) {
            return Err("history");
        }
    }
    // 3. Roles and the right.
    let roles = mina.roles().map_err(|_| "roles")?;
    if roles.roles.len() != 1 || roles.roles[0].id != OPS || roles.roles[0].members != vec![jo] {
        return Err("roles");
    }
    let right = mina
        .answer_right(helper)
        .map_err(|_| "rights")?
        .right
        .ok_or("rights")?;
    if right.roles != vec![OPS] || right.everyone || !right.people.is_empty() {
        return Err("rights");
    }
    // 4. The last role save, replayed with its opId and old revision.
    let before: u64 = std::fs::read_to_string(root.join("replay"))
        .map_err(|_| "receipt")?
        .trim()
        .parse()
        .map_err(|_| "receipt")?;
    let replay = mina
        .apply(
            OP_REVOKE,
            before,
            Command::SaveRole {
                role: OPS,
                name: "Ops".into(),
                members: vec![jo],
            },
        )
        .map_err(|_| "receipt")?;
    if replay.revision != before + 1 {
        return Err("receipt");
    }
    // 5–7. Who Helper may answer.
    let bot = store
        .bot(&bot_proof(group, &helper_key)?)
        .map_err(|_| "allowed")?;
    if may_ask(&bot, ASK_JO) != Some(true) || may_ask(&bot, ASK_KIM) != Some(false) {
        return Err("allowed");
    }
    let reply = |id: Id, text: &str| {
        signed(
            &message(group, general, id, roster.me, &helper_key, text),
            &helper_key,
            vec![],
            Some(helper),
        )
    };
    let (raw, meta) = reply(REPLY_JO, "Answer to Jo")?;
    let first = answer(&bot, &raw, &meta, ASK_JO).map_err(|_| "allowed")?;
    // The same reply again is the same commit, not a second one.
    let again = answer(&bot, &raw, &meta, ASK_JO).map_err(|_| "allowed")?;
    if again.seq != first.seq || again.id != first.id {
        return Err("allowed");
    }
    let denied = |r: spaces_store::Result<spaces_store::Ack>| {
        matches!(
            r,
            Err(spaces_store::Error::Policy(spaces_core::Error::Denied))
        )
    };
    let (raw, meta) = reply(REPLY_KIM, "Answer to Kim")?;
    if !denied(answer(&bot, &raw, &meta, ASK_KIM)) {
        return Err("denied");
    }
    let record = std::fs::read(root.join("pending-reply")).map_err(|_| "stale")?;
    let len = u32::from_be_bytes(
        record
            .get(..4)
            .ok_or("stale")?
            .try_into()
            .map_err(|_| "stale")?,
    ) as usize;
    let (raw, meta) = record[4..].split_at_checked(len).ok_or("stale")?;
    if !denied(answer(&bot, raw, meta, ASK_KIM)) {
        return Err("stale");
    }
    // Neither refused reply was kept; the allowed one is there once.
    let page = mina
        .listing(&List::newest(general, 12), ROOM, spaces_client_now())
        .map_err(|_| "persist")?;
    let count = |id: Id| page.messages.iter().filter(|m| m.id == id).count();
    if count(REPLY_JO) != 1 || count(REPLY_KIM) != 0 || count(PENDING) != 0 {
        return Err("persist");
    }
    Ok(())
}
