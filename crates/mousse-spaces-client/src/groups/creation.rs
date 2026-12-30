//! Create a Group on a standalone server after claiming creator rights with
//! an operator-issued setup link and code. Matches the desktop
//! `GroupCreationAdapter`: protect, connect, confirm, then create.
use super::{commands::token, object, Profile};
use crate::{
    profile::{destination, Candidate},
    Endpoint, Failure, Result, INVALID, STORAGE,
};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use spaces_client::{locator, ClaimState};
use spaces_core::{wire::Owner, Id};
use std::sync::Arc;
use zeroize::Zeroizing;

/// How long a protected input or reviewed candidate is held in memory: a
/// setup code's lifetime. Expired ones are dropped when the next is added,
/// so what is held stays bounded by time, not by count.
const HELD_MS: u64 = 600_000;
const HELD: std::time::Duration = std::time::Duration::from_millis(HELD_MS);

fn fresh_key() -> Result<SoftwareKey> {
    loop {
        let secret = Zeroizing::new(spaces_client::random::<32>()?);
        if let Ok(key) = SoftwareKey::from_secret_bytes(&secret) {
            return Ok(key);
        }
    }
}

fn opaque() -> Result<String> {
    Ok(hex::encode(spaces_client::random::<16>()?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Protect {
    value: String,
}

/// Consume the private input once. Only the one-use handle enters a request.
pub(super) fn protect(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Protect = object(input)?;
    let value = Zeroizing::new(req.value);
    if value.len() > 4096 {
        return Err(INVALID);
    }
    let handle = opaque()?;
    let now = std::time::Instant::now();
    profile.secrets.push((handle.clone(), value), now, HELD);
    Ok(json!({ "codeHandle": handle }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Connect {
    intent: String,
    locator: String,
    code_handle: String,
}

/// Parse a protected `<setup link> <code>` locally. Nothing is contacted.
pub(super) fn connect(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Connect = object(input)?;
    if req.intent != "create" || req.locator != "server_link" {
        return Err(Failure("unsupported"));
    }
    let now = std::time::Instant::now();
    profile.secrets.prune(now);
    let (_, (_, value)) = profile
        .secrets
        .take(|(h, _)| *h == req.code_handle)
        .ok_or(INVALID)?;
    let mut parts = value.split_whitespace();
    let (Some(link), Some(code), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(INVALID);
    };
    // Offline: the link itself names the server, also with no server saved.
    let parsed = locator::Locator::parse(
        link,
        spaces_client::now()?,
        locator::Context::AllowLoopbackSetup,
    );
    let Ok(locator::Locator::Setup(named)) = parsed else {
        return Err(INVALID);
    };
    // The saved server it names exactly, from the host or confirmed here.
    let server = profile
        .servers
        .iter()
        .find(|s| s.review_setup_link(link).is_ok_and(|r| r.matches))
        .cloned();
    // New: none saved there. Changed: that address saved with another key,
    // pin or mode, or the key at another address.
    let trust = match (&server, super::servers::standing(profile, &named)) {
        (Some(_), _) | (None, "known") => "verified",
        (None, other) => other,
    };
    let candidate_id = opaque()?;
    profile.candidates.push(
        Candidate {
            id: candidate_id.clone(),
            link: link.to_owned(),
            code: Zeroizing::new(code.to_owned()),
            server,
        },
        now,
        HELD,
    );
    Ok(
        json!({"candidateId":candidate_id,"host":format!("{}:{}", named.origin.host(), named.origin.port()),
        "fingerprint":hex::encode(named.fingerprint),"trust":trust,"capabilities":["create"]}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Confirm {
    operation_id: String,
    decision: String,
    #[serde(default)]
    candidate_id: Option<String>,
}

/// How long a delayed finish may still commit on the server: the code
/// lifetime plus the attempt window. Until then a saved claim is never dropped.
const CLAIM_WINDOW_MS: u64 = HELD_MS + 60_000;

/// A saved claim: handle, state, creator secret and start time (Unix ms).
type SavedClaim = (String, String, [u8; 32], u64);

/// The saved claim for one server, whatever confirmation started it.
fn saved_claim(profile: &Profile, server: &Endpoint) -> Result<Option<SavedClaim>> {
    Ok(profile
        .db
        .query_row(
            "SELECT handle,state,creator,started FROM servers WHERE destination=?
             ORDER BY state='ready' DESC LIMIT 1",
            [destination(server)?],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? as u64)),
        )
        .optional()?)
}

/// The server a confirmation is about: the one its candidate names, the only
/// one there is, or the one this operation began on. `None` when the candidate
/// names a server this profile does not have.
fn confirming(profile: &Profile, req: &Confirm) -> Result<Option<Arc<Endpoint>>> {
    let id = req.candidate_id.as_ref();
    let candidate = profile
        .candidates
        .get(|c| Some(&c.id) == id)
        .map(|(_, c)| c);
    if let Some(server) = candidate.and_then(|c| c.server.clone()) {
        return Ok(Some(server));
    }
    if let [only] = profile.servers.as_slice() {
        return Ok(Some(only.clone()));
    }
    if candidate.is_some() {
        return Ok(None);
    }
    let began: Option<String> = profile
        .db
        .query_row(
            "SELECT destination FROM servers WHERE op_id=?",
            [&req.operation_id],
            |r| r.get(0),
        )
        .optional()?;
    profile.server_for(&began.ok_or(INVALID)?).map(Some)
}

/// Claim creator rights with the reviewed candidate. Returns a server handle.
/// The creator key and claim are journaled per server before it is contacted.
/// Any later confirmation for the same server, even under a new operation ID,
/// resumes that claim through claim status.
pub(super) async fn confirm(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Confirm = object(input)?;
    if !token(&req.operation_id) {
        return Err(INVALID);
    }
    if req.decision != "connect" {
        return Ok(json!({"state":"failed","errorCode":"unsupported"}));
    }
    let op = req.operation_id.as_str();
    let Some(server) = confirming(profile, &req)? else {
        profile
            .candidates
            .take(|c| Some(&c.id) == req.candidate_id.as_ref());
        return Ok(json!({"state":"failed","errorCode":"trust_failed"}));
    };
    if let Some((handle, state, secret, started)) = saved_claim(profile, &server)? {
        if state == "ready" {
            return Ok(json!({"state":"ready","serverHandle":handle}));
        }
        let creator =
            SoftwareKey::from_secret_bytes(&Zeroizing::new(secret)).map_err(|_| STORAGE)?;
        match server.claim_status(&creator).await? {
            ClaimState::Installed => return ready(profile, &handle),
            // A delayed finish may still commit. Keep the key until it cannot.
            ClaimState::NotInstalled
                if state == "finishing"
                    && spaces_client::now()? < started.saturating_add(CLAIM_WINDOW_MS) =>
            {
                return Ok(json!({"state":"failed","errorCode":"pairing_pending"}));
            }
            ClaimState::NotInstalled => {
                profile
                    .db
                    .execute("DELETE FROM servers WHERE handle=?", [&handle])?;
                if req.candidate_id.is_none() {
                    return Ok(json!({"state":"failed","errorCode":"pairing_failed"}));
                }
            }
        }
    }
    let id = req.candidate_id.ok_or(INVALID)?;
    // A candidate is single use, whatever the outcome. A journaled claim
    // was resumed above; a new one never starts from an expired candidate.
    let (deadline, candidate) = profile.candidates.take(|c| c.id == id).ok_or(INVALID)?;
    if std::time::Instant::now() >= deadline {
        return Err(Failure("expired"));
    }
    if candidate.server.is_none() {
        return Ok(json!({"state":"failed","errorCode":"trust_failed"}));
    }
    let creator = fresh_key()?;
    let claim = spaces_client::random::<16>()?;
    let handle = opaque()?;
    profile.db.execute(
        "INSERT INTO servers(handle,op_id,creator,claim,state,started,destination)
         VALUES(?,?,?,?,'finishing',?,?)",
        params![
            handle,
            op,
            &*creator.secret_bytes(),
            claim,
            spaces_client::now()? as i64,
            destination(&server)?
        ],
    )?;
    // The row is saved as "may commit" before contact, so a stop at any
    // point keeps the key. The flag records whether the finish was sent.
    let sent = std::sync::atomic::AtomicBool::new(false);
    let outcome = server
        .claim_creator(&candidate.link, &candidate.code, &creator, claim, || {
            sent.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .await;
    let finishing = sent.load(std::sync::atomic::Ordering::SeqCst);
    let code = match outcome {
        Ok(()) => return ready(profile, &handle),
        // After a sent finish the outcome is unknown: keep the saved claim so
        // the next confirmation resolves it through claim status.
        Err(spaces_client::Error::Pairing) if finishing => {
            return Ok(json!({"state":"failed","errorCode":"pairing_failed"}))
        }
        Err(other) if finishing => return Err(other.into()),
        // Refused before the finish was sent: nothing can commit later.
        Err(spaces_client::Error::Pairing) => "pairing_failed",
        Err(spaces_client::Error::Trust) => "trust_failed",
        Err(other) => {
            profile
                .db
                .execute("DELETE FROM servers WHERE handle=?", [&handle])?;
            return Err(other.into());
        }
    };
    profile
        .db
        .execute("DELETE FROM servers WHERE handle=?", [&handle])?;
    Ok(json!({"state":"failed","errorCode":code}))
}

fn ready(profile: &Profile, handle: &str) -> Result<Value> {
    profile
        .db
        .execute("UPDATE servers SET state='ready' WHERE handle=?", [handle])?;
    Ok(json!({"state":"ready","serverHandle":handle}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Target {
    server_handle: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Destination {
    Hosted(String),
    Server(Target),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Create {
    op_id: String,
    target: Destination,
    name: String,
    display_name: String,
    // Project and agent IDs stay with the desktop.
    #[serde(default)]
    #[allow(dead_code)]
    project_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    agent_ids: Option<Vec<String>>,
}

/// Create a Group as the claimed creator. The owner key is journaled first.
pub(super) async fn create(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Create = object(input)?;
    if !token(&req.op_id) {
        return Err(INVALID);
    }
    let server = match req.target {
        Destination::Server(t) => t.server_handle,
        Destination::Hosted(h) if h == "hosted" => {
            return Ok(json!({"state":"failed","errorCode":"unsupported"}))
        }
        Destination::Hosted(_) => return Err(INVALID),
    };
    // Past the old limits only where the server echoes `long-names-v1`:
    // spaces-client checks that once connected.
    let name = spaces_core::read_label(&req.name).map_err(|_| Failure("invalid_name"))?;
    let display =
        spaces_core::read_label(&req.display_name).map_err(|_| Failure("invalid_name"))?;
    // The handle names the server it was claimed on, if the profile has it.
    let here: String = profile
        .db
        .query_row(
            "SELECT destination FROM servers WHERE handle=? AND state='ready'",
            [&server],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(crate::DENIED)?;
    profile.server_for(&here).map_err(|_| crate::DENIED)?;
    let request = json!({"server":server,"name":name,"displayName":display}).to_string();
    let saved: Option<String> = profile
        .db
        .query_row(
            "SELECT request FROM creations WHERE op_id=?",
            [&req.op_id],
            |r| r.get(0),
        )
        .optional()?;
    match saved {
        Some(saved) if saved != request => return Err(Failure("id_conflict")),
        Some(_) => {}
        None => {
            let owner = fresh_key()?;
            profile.db.execute(
                "INSERT INTO creations(op_id,request,secret,state,destination)
                 VALUES(?,?,?,'new',?)",
                params![req.op_id, request, &*owner.secret_bytes(), here],
            )?;
        }
    }
    submit(profile, &req.op_id).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Status {
    operation_id: String,
}

/// Resolve a create whose reply was lost. This only looks up the receipt:
/// it never sends the create. `retry` means the server has no such Group;
/// only an explicit `groups.create` with the same opId sends it again.
pub(super) async fn status(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Status = object(input)?;
    let known: bool = profile.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM creations WHERE op_id=?)",
        [&req.operation_id],
        |r| r.get(0),
    )?;
    if !known {
        return Ok(json!({"state":"retry"}));
    }
    let (server, creator, op, record, owner) = journaled(profile, &req.operation_id)?;
    let created = match server.create_status(&creator, op, record).await {
        Ok(Some(created)) => created,
        Ok(None) => return Ok(json!({"state":"retry"})),
        Err(spaces_client::Error::Transport) => return Ok(json!({"state":"pending"})),
        Err(e) => return Ok(json!({"state":"failed","errorCode":crate::Failure::from(e).code()})),
    };
    finish(profile, &server, &req.operation_id, created, owner)
}

/// Its server, creator, server operation ID, owner record and owner key.
type Journaled = (Arc<Endpoint>, SoftwareKey, Id, Owner, SoftwareKey);

/// A journaled create, for the server it was reviewed for only.
fn journaled(profile: &Profile, op_id: &str) -> Result<Journaled> {
    let (request, secret, reviewed): (String, [u8; 32], String) = profile.db.query_row(
        "SELECT request,secret,destination FROM creations WHERE op_id=?",
        [op_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let home = profile.server_for(&reviewed)?;
    let request: Value = serde_json::from_str(&request).map_err(|_| STORAGE)?;
    let (Some(server), Some(name), Some(display)) = (
        request["server"].as_str(),
        request["name"].as_str(),
        request["displayName"].as_str(),
    ) else {
        return Err(STORAGE);
    };
    let creator: [u8; 32] = profile
        .db
        .query_row(
            "SELECT creator FROM servers WHERE handle=? AND destination=? AND state='ready'",
            [server, reviewed.as_str()],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(crate::DENIED)?;
    let creator = SoftwareKey::from_secret_bytes(&Zeroizing::new(creator)).map_err(|_| STORAGE)?;
    let owner = SoftwareKey::from_secret_bytes(&Zeroizing::new(secret)).map_err(|_| STORAGE)?;
    // The same opId always maps to the same server operation ID.
    let digest = Sha256::new()
        .chain_update(b"spaces-profile-create-v1")
        .chain_update(profile.profile_id)
        .chain_update(op_id.as_bytes())
        .finalize();
    let mut op: Id = [0; 16];
    op.copy_from_slice(&digest[..16]);
    let record = Owner::new(op, name.to_owned(), display.to_owned(), &owner);
    Ok((home, creator, op, record, owner))
}

/// Send (or explicitly resend) the journaled create for `op_id`.
async fn submit(profile: &mut Profile, op_id: &str) -> Result<Value> {
    let (server, creator, op, record, owner) = journaled(profile, op_id)?;
    let created = match server.create(&creator, op, record).await {
        Ok(created) => created,
        // The create may have committed. Check status to resolve it.
        Err(spaces_client::Error::Transport) => return Ok(json!({"state":"pending"})),
        Err(e) => return Ok(json!({"state":"failed","errorCode":crate::Failure::from(e).code()})),
    };
    let done = finish(profile, &server, op_id, created, owner)?;
    super::genesis::submit_after_create(profile, &done).await;
    Ok(done)
}

/// Record and enroll a created Group, and report it.
fn finish(
    profile: &mut Profile,
    server: &Arc<Endpoint>,
    op_id: &str,
    created: spaces_client::Created,
    owner: SoftwareKey,
) -> Result<Value> {
    // First, so an ID the server may not use is never saved.
    let handle = profile.bind(server, created.group, owner)?;
    // A create resolved through status is journaled too; groups.list sends it.
    let _ = super::genesis::journal(&profile.db, &handle);
    profile.db.execute(
        "UPDATE creations SET grp=?,state='created' WHERE op_id=?",
        params![created.group, op_id],
    )?;
    Ok(json!({"state":"created","groupId":handle,"channelId":hex::encode(created.general)}))
}

#[cfg(test)]
mod held_tests {
    use super::*;
    use spaces_client::locator::{Connection, Context, Format, Locator, Trust};

    fn profile(root: &std::path::Path) -> Profile {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Profile::open_hosted(root, [9; 16]).unwrap()
    }

    fn handle(p: &mut Profile, n: u8) -> String {
        let link = Locator::Setup(Connection {
            origin: format!("https://s{n}.example.com").parse().unwrap(),
            fingerprint: [n; 32],
            trust: Trust::Ca,
        })
        .encode(
            Format::Paste,
            spaces_client::now().unwrap(),
            Context::Remote,
        )
        .unwrap();
        let value = json!({ "value": format!("{} CODE-1234", link.as_str()) });
        protect(p, &value.to_string()).unwrap()["codeHandle"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn block<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    /// A server nothing answers at, as a reviewed candidate names it.
    fn held(p: &mut Profile, id: &str, deadline: std::time::Instant) -> Arc<crate::Endpoint> {
        let server = Arc::new(crate::Endpoint {
            address: spaces_client::Address::Socket("127.0.0.1:9".parse().unwrap()),
            trust: spaces_client::Trust::Pinned {
                ca: Vec::new(),
                spki: [7; 32],
            },
            server: fresh_key().unwrap().public_key(),
            declare_features: true,
            reach: spaces_client::Reach::Any,
        });
        p.candidates.items.push_back((
            deadline,
            Candidate {
                id: id.into(),
                link: "link".into(),
                code: Zeroizing::new("CODE-1234".into()),
                server: Some(server.clone()),
            },
        ));
        server
    }

    #[test]
    fn an_expired_candidate_never_starts_a_claim_but_a_journaled_one_resumes() {
        let root = tempfile::tempdir().unwrap();
        let mut p = profile(root.path());
        let past = std::time::Instant::now();
        held(&mut p, "c1", past);
        let confirm_with = |id: &str| {
            json!({"operationId":"op1","decision":"connect","candidateId":id}).to_string()
        };
        assert_eq!(
            block(confirm(&mut p, &confirm_with("c1"))),
            Err(Failure("expired"))
        );
        // Spent, and nothing was journaled or sent.
        assert!(p.candidates.is_empty());
        let claims = |p: &Profile| -> i64 {
            p.db.query_row("SELECT count(*) FROM servers", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(claims(&p), 0);
        // A claim already journaled ready for that server still answers,
        // even from an expired candidate.
        let server = held(&mut p, "c2", past);
        p.db.execute(
            "INSERT INTO servers(handle,op_id,creator,claim,state,started,destination)
             VALUES('h1','op0',?,?,'ready',1,?)",
            params![[1u8; 32], [2u8; 16], destination(&server).unwrap()],
        )
        .unwrap();
        assert_eq!(
            block(confirm(&mut p, &confirm_with("c2"))),
            Ok(json!({"state":"ready","serverHandle":"h1"}))
        );
    }

    fn connected(p: &mut Profile, handle: &str) -> Result<Value> {
        let req = json!({"intent":"create","locator":"server_link","codeHandle":handle});
        connect(p, &req.to_string())
    }

    #[test]
    fn twenty_setups_are_all_held_until_they_expire() {
        let root = tempfile::tempdir().unwrap();
        let mut p = profile(root.path());
        // Well past the old eight: every input and candidate is kept.
        let handles: Vec<String> = (1..=20).map(|n| handle(&mut p, n)).collect();
        assert_eq!(p.secrets.len(), 20);
        let mut ids = Vec::new();
        for h in &handles {
            ids.push(connected(&mut p, h).unwrap()["candidateId"].clone());
        }
        assert!(p.secrets.is_empty());
        let held: Vec<Value> = p.candidates.iter().map(|c| json!(c.id)).collect();
        assert_eq!(held, ids);

        // Expired ones are dropped when the next is added, and an expired
        // handle no longer connects.
        let past = std::time::Instant::now();
        for (deadline, _) in p.candidates.items.iter_mut().take(5) {
            *deadline = past;
        }
        let (stale, fresh) = (handle(&mut p, 21), handle(&mut p, 22));
        p.secrets.items[0].0 = past;
        assert_eq!(connected(&mut p, &stale), Err(INVALID));
        connected(&mut p, &fresh).unwrap();
        assert!(p.secrets.is_empty());
        assert_eq!(p.candidates.len(), 16);
        assert_eq!(json!(p.candidates.iter().next().unwrap().id), ids[5]);
    }
}
