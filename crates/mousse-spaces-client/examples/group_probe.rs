//! Loopback integration with Plus's account test. Only the parent holds
//! the HTTP session. The embedded profile talks directly to the WSS node.
//!
//! `group_probe <dir> <action>`, where the action is `initialize`, `delete`,
//! `invite [<spaceIdHex>]`, `show [<spaceIdHex>]`, `join <locator>` or
//! `approve [<spaceIdHex>|-] [<requestIdHex>]`. Requests to Plus are
//! `<path> <hex>` lines on stdout; every action but `initialize` and `delete`
//! ends with one JSON line that starts with `{`. A refused operation
//! prints `{"error":"<code>"}` and exits with status 1; a short or missing
//! reply from the driver prints `{"error":"bridge"}`.
use mousse_net_core::cbor::{
    self, Fields,
    Value::{Bytes, Map, Text, Uint},
};
use mousse_spaces_client::{Operation, Profile};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

/// Set when the driver's reply was short or missing: whatever the library
/// makes of it, the probe reports `bridge`.
static BRIDGE_FAILED: AtomicBool = AtomicBool::new(false);

/// One driver reply: 2-byte status, 4-byte length, then that many bytes.
/// The length is untrusted, so the body is read as it comes, never
/// allocated up front. `None` on EOF or a short read.
fn read_reply(input: &mut impl Read) -> Option<(u16, Vec<u8>)> {
    let mut header = [0; 6];
    input.read_exact(&mut header).ok()?;
    let status = u16::from_be_bytes([header[0], header[1]]);
    let len = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
    let mut answer = Vec::new();
    input.take(u64::from(len)).read_to_end(&mut answer).ok()?;
    (answer.len() as u64 == u64::from(len)).then_some((status, answer))
}

async fn post(path: &'static str, body: Vec<u8>) -> Option<(u16, Vec<u8>)> {
    println!("{path} {}", hex::encode(body));
    io::stdout().flush().unwrap();
    let reply = read_reply(&mut io::stdin().lock());
    if reply.is_none() {
        BRIDGE_FAILED.store(true, Ordering::SeqCst);
    }
    reply
}

/// Print the result line, or the error code and exit non-zero.
fn finish(result: Result<Value, String>) {
    let result = match result {
        _ if BRIDGE_FAILED.load(Ordering::SeqCst) => Err("bridge".to_owned()),
        other => other,
    };
    match result {
        Ok(value) => println!("{value}"),
        Err(code) => {
            println!("{}", json!({"error":code}));
            io::stdout().flush().unwrap();
            std::process::exit(1);
        }
    }
}

/// The target Group in this profile's list, after `discover`. Plus lists
/// Spaces without names, so a discovered Group is picked by its Space ID, or
/// as the only Group listed, never by name. Already-joined Groups list no
/// Space ID: for them the name "Team" is the fallback.
async fn target(p: &mut Profile, space: Option<&str>) -> Result<Value, String> {
    // The list comes a page at a time; discovered Groups are on the last.
    let (mut groups, mut input) = (vec![], json!({}));
    loop {
        let mut list = p
            .plus_request("groups.list", &input.to_string(), post)
            .await
            .map_err(|e| e.code().to_owned())?;
        if let Value::Array(page) = list["groups"].take() {
            groups.extend(page);
        }
        match &list["next"] {
            Value::String(next) => input = json!({"cursor":next}),
            _ => break,
        }
    }
    pick(&groups, space)
}

/// The listed Group a probe acts on. A given Space ID must match a listed
/// row: no other Group stands in for it. Without one, the only Group, or
/// else the one named "Team" (already-joined Groups list no Space ID).
fn pick(groups: &[Value], space: Option<&str>) -> Result<Value, String> {
    let named = || groups.iter().find(|g| g["name"] == "Team").cloned();
    let picked = match space {
        Some(space) => groups
            .iter()
            .find(|g| g["spaceId"].as_str() == Some(space))
            .cloned(),
        None if groups.len() == 1 => groups.first().cloned(),
        None if groups.is_empty() => None,
        None => Some(named().ok_or("ambiguous")?),
    };
    picked
        .filter(|g| g["groupId"].is_string())
        .ok_or_else(|| "not_found".to_owned())
}

/// An invitation to the Group. The bridge cannot carry `groups.invite`, so
/// the `open` pass comes through `groups.info` and the invite reuses it.
async fn invite(p: &mut Profile, group: Value) -> mousse_spaces_client::Result<Value> {
    let id = json!({"groupId":group["groupId"]}).to_string();
    // A discovered Group enrolls on `groups.info`, which answers with the
    // enrolled `groupId`; only `info` and `open` accept the discovered one.
    let group = p.plus_request("groups.info", &id, post).await?;
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 3_600_000;
    let input = json!({"groupId":group["groupId"],"opId":format!("probe-invite-{expires}"),"action":"invite.issue",
        "purpose":"member","expires":expires});
    let issued = p.request(Operation::Invite, &input.to_string()).await?;
    Ok(json!({"inviteId":issued["inviteId"],"locator":issued["locator"]}))
}

/// Discovery as the desktop runs it: page Plus's `/v1/spaces/list` and hand
/// the active Spaces to `groups.hosted.sync`, which records them without a
/// device key. A fresh profile on the same account then lists the Group
/// (unnamed: Plus has no names), and opening it enrolls a key. Plus marks
/// new-device enrollment with `3: 1` on the first page; without it the
/// desktop syncs nothing, and so does this. The cursor is followed to the
/// end; a repeated or malformed one is a `paging` error, never a partial
/// sync.
async fn discover(p: &mut Profile) -> Result<(), String> {
    let unavailable = |_| "unavailable".to_owned();
    let (mut spaces, mut cursor, mut seen) = (vec![], None, std::collections::HashSet::new());
    for page in 0.. {
        let mut fields = vec![];
        if let Some(cursor) = &cursor {
            fields.push((1, Bytes(Vec::clone(cursor))));
        }
        fields.push((2, Uint(64)));
        let (status, body) = post("/v1/spaces/list", cbor::encode(&Map(fields)))
            .await
            .ok_or("offline")?;
        let mut reply = Fields::decode(&body).map_err(unavailable)?;
        if status != 200 {
            return Err(reply.text(1).unwrap_or_else(|_| "unavailable".into()));
        }
        if page == 0 && reply.optional(3) != Some(Uint(1)) {
            break;
        }
        for entry in reply.array(1).map_err(unavailable)? {
            let Ok(mut entry) = Fields::from_value(entry) else {
                continue;
            };
            let (Some(Bytes(space)), Some(Text(state))) = (entry.optional(1), entry.optional(2))
            else {
                continue;
            };
            if space.len() != 16 || state != "active" {
                continue;
            }
            let mut space = json!({"spaceId":hex::encode(space),"state":"active",
                "epoch":match entry.optional(4) { Some(Uint(epoch)) => epoch, _ => 0 },
                "owned":entry.optional(3) == Some(Text("owner".into()))});
            if let Some(Text(name)) = entry.optional(5) {
                if !name.trim().is_empty() {
                    space["name"] = json!(name.trim().chars().take(120).collect::<String>());
                }
            }
            spaces.push(space);
        }
        match reply.optional(2) {
            None => break,
            Some(Bytes(next)) if next.len() == 16 && seen.insert(next.clone()) => {
                cursor = Some(next);
            }
            Some(_) => return Err("paging".into()),
        }
    }
    let input = json!({"spaces":spaces,"complete":true}).to_string();
    p.request(Operation::HostedSync, &input)
        .await
        .map(drop)
        .map_err(|e| e.code().to_owned())
}

/// Plus's `/v1/spaces/resolve` for the device key a pass event names, as the
/// desktop asks for it. Returns the `groups.pass.supply` fields or Plus's code.
async fn resolve(event: &Value, purpose: &str, invite: Option<&str>) -> Result<Value, String> {
    let hex_field = |name: &str| {
        hex::decode(event[name].as_str().unwrap_or_default()).map_err(|_| "invalid".to_owned())
    };
    let mut fields = vec![
        (1, Bytes(spaces_client::random::<16>().unwrap().to_vec())),
        (2, Bytes(hex_field("spaceId")?)),
        (3, Bytes(hex_field("devicePublicKey")?)),
        (4, Text(purpose.into())),
    ];
    if let Some(invite) = invite {
        fields.push((7, Bytes(hex::decode(invite).map_err(|_| "invalid")?)));
    }
    let (status, body) = post("/v1/spaces/resolve", cbor::encode(&Map(fields)))
        .await
        .ok_or("offline")?;
    let unavailable = |_| "unavailable".to_owned();
    let mut reply = Fields::decode(&body).map_err(unavailable)?;
    if status != 200 {
        return Err(reply.text(1).unwrap_or_else(|_| "unavailable".into()));
    }
    let url = reply.text(1).map_err(unavailable)?;
    let host = url.strip_prefix("wss://").ok_or("unavailable")?;
    Ok(json!({"spaceId":event["spaceId"],"purpose":purpose,
        "origin":format!("https://{}", host.strip_suffix('/').unwrap_or(host)),
        "serverKey":hex::encode(reply.fixed::<65>(2).map_err(unavailable)?),
        "pass":hex::encode(reply.bytes(4).map_err(unavailable)?),
        "expires":reply.uint(5).map_err(unavailable)?}))
}

/// Supply a member pass the way the desktop does: refresh the pinned issuer
/// keys once when the child refuses the pass as `pass_invalid`.
async fn supply(p: &mut Profile, input: &Value) -> Result<(), String> {
    let text = input.to_string();
    match p.request(Operation::PassSupply, &text).await {
        Err(e) if e.code() == "pass_invalid" => {}
        other => return other.map(drop).map_err(|e| e.code().to_owned()),
    }
    pin_issuers(p).await.map_err(|_| "pass_invalid")?;
    p.request(Operation::PassSupply, &text)
        .await
        .map(drop)
        .map_err(|e| e.code().to_owned())
}

/// Plus's issuer keys from `/v1/spaces/issuers`, pinned with
/// `groups.issuers.set`, as the desktop does when it starts. A hosted join
/// is `unsupported` until the profile pins them.
async fn pin_issuers(p: &mut Profile) -> Result<(), String> {
    let (status, body) = post("/v1/spaces/issuers", cbor::encode(&Map(vec![])))
        .await
        .ok_or("offline")?;
    let unavailable = |_| "unavailable".to_owned();
    let mut reply = Fields::decode(&body).map_err(unavailable)?;
    if status != 200 {
        return Err(reply.text(1).unwrap_or_else(|_| "unavailable".into()));
    }
    let generation = reply.uint(1).map_err(unavailable)?;
    let mut keys = vec![];
    for entry in reply.array(2).map_err(unavailable)? {
        let mut key = Fields::from_value(entry).map_err(unavailable)?;
        keys.push(hex::encode(key.fixed::<65>(2).map_err(unavailable)?));
    }
    let set = json!({"issuers":keys,"generation":generation}).to_string();
    p.request(Operation::IssuersSet, &set)
        .await
        .map(drop)
        .map_err(|e| e.code().to_owned())
}

/// Join with a hosted locator without the bridge, as the desktop does:
/// `groups.join`, a `join` pass from Plus for each pass event (an `open` pass
/// under the same join when Plus answers `conflict`), then the join again.
/// The operation ID comes from the locator, so a rerun resumes the same join.
async fn join(p: &mut Profile, locator: &str) -> Result<Value, String> {
    let op = format!("probe-join-{}", hex::encode(&Sha256::digest(locator)[..16]));
    let input = json!({"operationId":op,"locator":locator,"displayName":"Probe"}).to_string();
    if !p.has_plus_issuers() {
        pin_issuers(p).await?;
    }
    for _ in 0..4 {
        p.take_events();
        let failure = match p.request(Operation::Join, &input).await {
            Ok(result) if result["state"] == "joined" => {
                return Ok(json!({"groupId":result["groupId"],"memberId":result["memberId"]}));
            }
            Ok(result) => {
                let code = result["errorCode"].as_str().or(result["state"].as_str());
                return Err(code.unwrap_or("invalid").to_owned());
            }
            Err(failure) => failure,
        };
        if failure.code() != "pass_required" {
            return Err(failure.code().to_owned());
        }
        let event = p
            .take_events()
            .into_iter()
            .find(|e| e["devicePublicKey"].is_string() && e["joinOpId"] == op.as_str())
            .ok_or("pass_required")?;
        let mut pass = match event["purpose"].as_str() {
            Some("join") => match resolve(&event, "join", event["inviteId"].as_str()).await {
                Err(code) if code == "conflict" => resolve(&event, "open", None).await?,
                other => other?,
            },
            Some("open") => resolve(&event, "open", None).await?,
            _ => return Err("invalid".into()),
        };
        pass["joinOpId"] = json!(op);
        supply(p, &pass).await?;
    }
    Err("pass_required".into())
}

/// This profile's member state in the Group. A channel is writable unless only
/// admins post there and this member is neither owner nor admin.
async fn show(p: &mut Profile, group: Value) -> mousse_spaces_client::Result<Value> {
    let id = json!({"groupId":group["groupId"]}).to_string();
    let info = p.plus_request("groups.info", &id, post).await?;
    // A discovered Group enrolls here: use the enrolled `groupId` it answers.
    let group = json!({"groupId":info["groupId"]});
    let admin = matches!(info["role"].as_str(), Some("owner" | "admin"));
    let (mut read, mut write) = (vec![], vec![]);
    for channel in info["channels"].as_array().into_iter().flatten() {
        let input = json!({"groupId":group["groupId"],"channelId":channel["channelId"]});
        let state = p
            .plus_request("groups.channels.info", &input.to_string(), post)
            .await?;
        read.push(channel["channelId"].clone());
        if admin || state["adminsOnly"] != true {
            write.push(channel["channelId"].clone());
        }
    }
    Ok(
        json!({"groupId":group["groupId"],"memberId":info["myMemberId"],"roles":[info["role"]],
        "read":read,"write":write}),
    )
}

/// Approve the Group's pending join requests, every one or the one named,
/// with the desktop's `groups.pending.list` and `groups.pending.decide`. The
/// list is followed to its end; a repeated cursor is a `paging` error.
async fn approve(p: &mut Profile, group: Value, request: Option<&str>) -> Result<Value, String> {
    let code = |e: mousse_spaces_client::Failure| e.code().to_owned();
    let id = json!({"groupId":group["groupId"]}).to_string();
    // The enrolled `groupId`, as `groups.info` answers for a discovered one.
    let info = p
        .plus_request("groups.info", &id, post)
        .await
        .map_err(code)?;
    let group = info["groupId"].clone();
    let (mut pending, mut input, mut seen) = (vec![], json!({"groupId":group}), vec![]);
    loop {
        let mut page = p
            .plus_request("groups.pending.list", &input.to_string(), post)
            .await
            .map_err(code)?;
        if let Value::Array(rows) = page["requests"].take() {
            pending.extend(
                rows.into_iter()
                    .filter_map(|r| r["requestId"].as_str().map(str::to_owned)),
            );
        }
        match page["next"].take() {
            Value::Null => break,
            Value::String(next) if !seen.contains(&next) => {
                seen.push(next.clone());
                input = json!({"groupId":group,"cursor":next});
            }
            _ => return Err("paging".into()),
        }
    }
    if let Some(request) = request {
        if !pending.iter().any(|r| r == request) {
            return Err("not_found".into());
        }
        pending.retain(|r| r == request);
    }
    let mut revision = info["revision"].clone();
    for request in &pending {
        // Each decision moves the revision on; the next one expects it.
        let input = json!({"groupId":group,"opId":format!("probe-approve-{request}"),
            "expectedRevision":revision,"requestId":request,"approve":true});
        let decided = p
            .plus_request("groups.pending.decide", &input.to_string(), post)
            .await
            .map_err(code)?;
        revision = decided["revision"].clone();
    }
    Ok(json!({"approved":pending}))
}

#[tokio::main]
async fn main() {
    let dir = PathBuf::from(env::args_os().nth(1).unwrap());
    let action = env::args().nth(2).unwrap();
    if action == "cert" {
        let leaf = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&leaf)
            .unwrap();
        fs::write(dir.join("c"), cert.der()).unwrap();
        fs::write(dir.join("k"), leaf.serialize_der()).unwrap();
        fs::create_dir(dir.join("client")).unwrap();
        return;
    }
    let mut p = Profile::open_hosted(&dir.join("client"), [1; 16]).unwrap();
    p.set_hosted_roots(Some(vec![fs::read(dir.join("c")).unwrap()]));
    match action.as_str() {
        "initialize" => {
            let input = json!({"opId":hex::encode([3;16]),"target":"hosted","name":"Team","displayName":"Ada"});
            let result = p
                .plus_request("groups.create", &input.to_string(), post)
                .await
                .unwrap();
            assert_eq!(result["state"], "created");
            assert!(p.pending_hosted().unwrap().is_none());
        }
        "delete" => {
            let list = p.plus_request("groups.list", "{}", post).await.unwrap();
            let group = &list["groups"][0];
            assert_eq!(group["name"], "Team");
            let input = json!({"groupId":group["groupId"],"expectedRevision":group["revision"],"opId":"delete-1"});
            let deleted = p
                .plus_request("groups.delete", &input.to_string(), post)
                .await
                .unwrap();
            assert!(deleted["revision"].is_string());
            assert_eq!(
                p.plus_request("groups.list", "{}", post).await.unwrap()["groups"],
                json!([])
            );
        }

        "join" => {
            let Some(locator) = env::args().nth(3) else {
                return finish(Err("usage: group_probe <dir> join <locator>".into()));
            };
            finish(join(&mut p, &locator).await)
        }
        "invite" | "show" | "approve" => {
            let space = env::args().nth(3).filter(|s| s != "-");
            let group = match discover(&mut p).await {
                Ok(()) => target(&mut p, space.as_deref()).await,
                Err(code) => Err(code),
            };
            let result = match group {
                Ok(group) if action == "approve" => {
                    let request = env::args().nth(4);
                    return finish(approve(&mut p, group, request.as_deref()).await);
                }
                Ok(group) if action == "invite" => invite(&mut p, group).await,
                Ok(group) => show(&mut p, group).await,
                Err(code) => return finish(Err(code)),
            };
            finish(result.map_err(|e| e.code().into()))
        }
        _ => panic!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_given_space_id_never_falls_back_to_the_name() {
        let team = json!({"groupId":"g1","name":"Team"});
        let found = json!({"groupId":"g2","spaceId":"aa","name":"Group aa"});
        let groups = [team.clone(), found.clone()];
        assert_eq!(pick(&groups, Some("aa")), Ok(found));
        assert_eq!(pick(&groups, Some("bb")), Err("not_found".into()));
        assert_eq!(pick(&groups, None), Ok(team.clone()));
        assert_eq!(
            pick(std::slice::from_ref(&team), Some("bb")),
            Err("not_found".into())
        );
        let other = json!({"groupId":"g3","name":"Other"});
        let unnamed = [other.clone(), json!({"groupId":"g4"})];
        assert_eq!(pick(&unnamed, None), Err("ambiguous".into()));
        assert_eq!(pick(&[], None), Err("not_found".into()));
    }

    #[test]
    fn a_short_reply_is_refused_without_trusting_its_length() {
        let reply = |len: u32, body: &[u8]| {
            let mut bytes = 200u16.to_be_bytes().to_vec();
            bytes.extend(len.to_be_bytes());
            bytes.extend(body);
            bytes
        };
        let read = |bytes: Vec<u8>| read_reply(&mut io::Cursor::new(bytes));
        assert_eq!(read(reply(2, b"ok")), Some((200, b"ok".to_vec())));
        assert_eq!(read(reply(0, b"")), Some((200, vec![])));
        assert_eq!(read(reply(3, b"ok")), None);
        // A huge claimed length with nothing behind it: no allocation, no panic.
        assert_eq!(read(reply(u32::MAX, b"x")), None);
        assert_eq!(read(vec![0, 200, 0]), None);
        assert_eq!(read(vec![]), None);
    }
}
