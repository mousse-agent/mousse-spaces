//! Plus-hosted coverage of the stage 4 features on a managed node: a Group
//! created through Plus (its local-authority genesis sent by the creating
//! device's first list), driven through the desktop child like the app.
//! Each feature has its positive case, a refusal and a permission change.
//! Shares the node and pass helpers of `hosted.rs`.
use super::*;
use tempfile::TempDir;

/// The owner's profile on a managed node, with a live watch on general (as
/// the app keeps one; private work and the owner stream need it).
struct Hosted {
    _data: TempDir,
    dir: TempDir,
    port: u16,
    device: PublicKey,
    group: String,
    channel: String,
    p: Pipe,
    stop: tokio::sync::oneshot::Sender<()>,
    /// Ends once the node has stopped and let go of its store.
    node: tokio::task::JoinHandle<()>,
}

/// One person in the Group, on a profile of their own.
struct Member {
    dir: TempDir,
    group: String,
    channel: String,
    id: Value,
    p: Pipe,
    /// The person's number, as `join` was given it, and this device's key.
    n: u8,
    device: PublicKey,
}

fn issuer() -> SoftwareKey {
    key(0x11)
}

/// A hosted-only profile in `dir` that trusts the node's root and Plus.
fn write_profile(dir: &Path, root: &[u8], id: u8) {
    #[cfg(unix)]
    protect(dir, 0o700);
    fs::write(dir.join("hosted.der"), root).unwrap();
    fs::write(
        dir.join("profile.json"),
        serde_json::to_vec(&json!({
            "version":1,"profileId":hex::encode([id;16]),"hostedRoots":"hosted.der",
            "plusIssuers":[hex::encode(issuer().public_key().as_bytes())]
        }))
        .unwrap(),
    )
    .unwrap();
}

/// What the parent supplies for a pass Plus signed for `person`.
fn supplied(port: u16, purpose: &str, person: u8, device: &PublicKey, extra: Value) -> Value {
    // The owner's passes name the endpoint the other hosted tests use.
    let endpoint = if person == 7 {
        [0xe0; 32]
    } else {
        [person; 32]
    };
    supplied_at(port, purpose, person, endpoint, device, extra)
}

/// [`supplied`] for a device of `person` linked as `endpoint`.
fn supplied_at(
    port: u16,
    purpose: &str,
    person: u8,
    endpoint: [u8; 32],
    device: &PublicKey,
    extra: Value,
) -> Value {
    supplied_lasting(port, purpose, person, endpoint, device, extra, 120_000)
}

/// [`supplied_at`] for a pass that lives `lifetime` ms.
fn supplied_lasting(
    port: u16,
    purpose: &str,
    person: u8,
    endpoint: [u8; 32],
    device: &PublicKey,
    extra: Value,
    lifetime: u64,
) -> Value {
    let mut claim = claims(
        &issuer(),
        &key(1).public_key(),
        1,
        device,
        purpose,
        lifetime,
    );
    claim.person_ref = [person; 32];
    claim.endpoint_ref = endpoint;
    if let Some(invite) = extra.get("inviteId").and_then(Value::as_str) {
        claim.invite_id = Some(hex::decode(invite).unwrap().try_into().unwrap());
    }
    let (bytes, expires) = sign(&issuer(), claim);
    let mut input = json!({"spaceId":hex::encode(SPACE),"purpose":purpose,
        "origin":format!("https://localhost:{port}"),
        "serverKey":hex::encode(key(1).public_key().as_bytes()),"pass":bytes,"expires":expires});
    for (k, v) in extra.as_object().unwrap() {
        if k != "inviteId" {
            input[k] = v.clone();
        }
    }
    input
}

fn open_pass(h: &Hosted) -> Value {
    supplied(h.port, "open", 7, &h.device, json!({}))
}

/// An `open` pass for `person`'s `device` that lives as long as a pass may
/// (10 minutes, five times the usual), so a slow run of a long test meets
/// neither its expiry nor its renewal (#202).
fn lasting_open(port: u16, person: u8, device: &PublicKey) -> Value {
    let endpoint = if person == 7 {
        [0xe0; 32]
    } else {
        [person; 32]
    };
    let lifetime = spaces_core::pass::MAX_LIFETIME_MS;
    supplied_lasting(port, "open", person, endpoint, device, json!({}), lifetime)
}

/// The owner's child, naming on stderr the step and server code of a
/// failure (`MOUSSE_SPACES_DIAG`, debug builds).
fn start_diag(dir: &Path) -> Pipe {
    let starting = spaces_store::starting_children();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_mousse-spaces-client"))
        .arg("stdio")
        .current_dir(dir)
        .env("MOUSSE_SPACES_DIAG", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(starting);
    Pipe(child, 0)
}

/// Ends a child and returns what it wrote on stderr.
fn stderr_of(p: Pipe) -> String {
    let mut child = p.0;
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Ends a child that may still have watch events to write.
fn kill(p: Pipe) {
    let mut child = p.0;
    let _ = child.kill();
    let _ = child.wait();
}

fn has(methods: &[String], m: &str) -> bool {
    methods.iter().any(|x| x == m)
}

fn methods(p: &mut Pipe, group: &str) -> Vec<String> {
    let (_, features) = p.call("groups.features", &json!({"groupId":group}));
    features["result"]["methods"]
        .as_array()
        .unwrap_or_else(|| panic!("{features}"))
        .iter()
        .map(|m| m.as_str().unwrap().to_owned())
        .collect()
}

/// The pass requests among `events`, ignoring live watch notices.
fn needs(events: &[Value]) -> Vec<&Value> {
    events.iter().filter(|e| e["ev"] == "pass.needed").collect()
}

fn watch(p: &mut Pipe, group: &str, channel: &str) {
    let (_, watched) = p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[channel]}),
    );
    assert!(watched["result"].is_object(), "{watched}");
}

/// Creates the Group through Plus and readies the owner as the app does:
/// an open pass, the first list (which sends the local genesis), a watch,
/// and this device's seal key announced.
async fn hosted() -> Hosted {
    let mut h = created().await;
    let (_, listed) = h.p.call("groups.list", &json!({}));
    assert_eq!(
        listed["result"]["groups"][0]["groupId"], h.group,
        "{listed}"
    );
    watch(&mut h.p, &h.group, &h.channel);
    let (_, enrolled) =
        h.p.call("groups.private.channels", &json!({"groupId":h.group}));
    assert!(enrolled["result"].is_object(), "{enrolled}");
    h
}

/// Creates the Group through Plus and supplies the owner's open pass; no
/// list yet, so the server holds no genesis.
async fn created() -> Hosted {
    let data = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(data.path(), 0o700);
    stage_node(&data.path().join("managed"), SPACE);
    let (port, root, stop, node) = serve_node(&data.path().join("managed"), SPACE).await;
    let dir = tempfile::tempdir().unwrap();
    write_profile(dir.path(), &root, 9);
    let mut p = start_diag(dir.path());
    p.call("hello", &json!({"version":2}));
    let create = json!({"target":"hosted","opId":OP,"name":"Team","displayName":"Ada"});
    let (_, reserving) = p.call("groups.create", &create);
    let device = PublicKey::from_sec1(
        &hex::decode(reserving["result"]["devicePublicKey"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let init = supplied(port, "initialize", 7, &device, json!({"creationOpId":OP}));
    assert_eq!(p.call("groups.pass.supply", &init).1["result"], json!({}));
    let (_, created) = p.call("groups.create", &create);
    assert_eq!(created["result"]["state"], "created", "{created}");
    let group = created["result"]["groupId"].as_str().unwrap().to_owned();
    let channel = created["result"]["channelId"].as_str().unwrap().to_owned();
    let mut h = Hosted {
        _data: data,
        dir,
        port,
        device,
        group,
        channel,
        p,
        stop,
        node,
    };
    let open = open_pass(&h);
    assert_eq!(h.p.call("groups.pass.supply", &open).1["result"], json!({}));
    h
}

/// Invites, admits and readies one more person (`n` names their profile
/// and Plus account): joined, listed, watching, seal key announced.
fn join(h: &mut Hosted, n: u8, name: &str) -> Member {
    let dir = tempfile::tempdir().unwrap();
    write_profile(
        dir.path(),
        &fs::read(h.dir.path().join("hosted.der")).unwrap(),
        n,
    );
    let mut g = Pipe::start(dir.path());
    g.call("hello", &json!({"version":2}));
    let op = format!("join-{n}");
    let issue = json!({"groupId":h.group,"opId":format!("invite-{n}"),"action":"invite.issue",
        "purpose":"member","expires":now().unwrap() + 3_600_000});
    let (_, invite) = h.p.call("groups.invite", &issue);
    let invite = invite["result"].clone();
    let request = json!({"locator":invite["locator"],"operationId":op,"displayName":name});
    let (events, reply) = g.call("groups.join", &request);
    assert_eq!(reply["error"], "pass_required", "{reply}");
    let device = PublicKey::from_sec1(
        &hex::decode(needs(&events)[0]["devicePublicKey"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let port = h.port;
    let pass_for = |purpose: &str, extra: Value| supplied(port, purpose, n, &device, extra);
    let applying = pass_for("join", json!({"joinOpId":op,"inviteId":invite["inviteId"]}));
    assert_eq!(
        g.call("groups.pass.supply", &applying).1["result"],
        json!({})
    );
    let (_, applied) = g.call("groups.join", &request);
    assert_eq!(applied["result"]["state"], "pending", "{applied}");
    let scope = json!({"groupId":h.group});
    let (_, pending) = h.p.call("groups.pending.list", &scope);
    let request_id = pending["result"]["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["comparison"] == applied["result"]["comparison"])
        .unwrap_or_else(|| panic!("{pending}"))["requestId"]
        .clone();
    let revision = h.p.call("groups.info", &scope).1["result"]["revision"].clone();
    let decide = json!({"groupId":h.group,"opId":format!("admit-{n}"),
        "expectedRevision":revision,"requestId":request_id,"approve":true});
    let (_, approved) = h.p.call("groups.pending.decide", &decide);
    assert!(approved["result"]["revision"].is_string(), "{approved}");
    let joining = pass_for("open", json!({"joinOpId":op}));
    assert_eq!(
        g.call("groups.pass.supply", &joining).1["result"],
        json!({})
    );
    let (_, joined) = g.call("groups.join.status", &json!({"operationId":op}));
    assert_eq!(joined["result"]["state"], "joined", "{joined}");
    let group = joined["result"]["groupId"].as_str().unwrap().to_owned();
    let channel = joined["result"]["channelId"].as_str().unwrap().to_owned();
    let open = pass_for("open", json!({}));
    assert_eq!(g.call("groups.pass.supply", &open).1["result"], json!({}));
    let (_, listed) = g.call("groups.list", &json!({}));
    assert!(listed["result"]["groups"].is_array(), "{listed}");
    watch(&mut g, &group, &channel);
    let (_, enrolled) = g.call("groups.private.channels", &json!({"groupId":group}));
    assert!(enrolled["result"].is_object(), "{enrolled}");
    let id = g.call("groups.info", &json!({"groupId":group})).1["result"]["myMemberId"].clone();
    assert!(id.is_string());
    Member {
        dir,
        group,
        channel,
        id,
        p: g,
        n,
        device,
    }
}

/// Private conversations on a Plus-hosted Group: start, send, open and list
/// with the local receipt; a member who is not a reader gets nothing; a
/// reader removed is refused at the next open and send; and after a cold
/// start the owner's process reopens the conversation and its receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_private_conversations_refuse_non_readers_and_removed_readers() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let mut sam = join(&mut h, 0x22, "Sam");
    let (group, channel) = (h.group.clone(), h.channel.clone());
    assert!(
        has(&methods(&mut h.p, &group), "groups.private.start"),
        "private is offered on a verified hosted Group"
    );

    let (_, preview) = h.p.call(
        "groups.private.preview",
        &json!({"groupId":group,"channelId":channel,"memberIds":[jo.id],"botIds":[]}),
    );
    assert_eq!(preview["result"]["version"], 1, "{preview}");
    let start = json!({"groupId":group,"channelId":channel,"memberIds":[jo.id],"botIds":[],
        "clientMessageId":"start-1","text":"Between us","mentions":[],"audienceVersion":1});
    let (_, started) = h.p.call("groups.private.start", &start);
    let conversation = started["result"]["conversationId"].clone();
    assert!(conversation.is_string(), "{started}");
    let receipt = started["result"]["receipt"].clone();
    assert_eq!(receipt["clientMessageId"], "start-1", "{started}");
    assert_eq!(receipt["sequence"], "1", "{started}");
    // The local receipt: a lost reply and a status read give the same one,
    // and nothing is started twice.
    assert_eq!(
        h.p.call("groups.private.start", &start).1["result"]["receipt"],
        receipt
    );
    let status = json!({"groupId":group,"opId":"start-1"});
    assert_eq!(
        h.p.call("groups.private.status", &status).1["result"]["receipt"],
        receipt
    );
    let mut changed = start.clone();
    changed["text"] = json!("Something else");
    assert_eq!(
        h.p.call("groups.private.start", &changed).1["error"],
        "id_conflict"
    );

    // Jo, the chosen reader, lists, opens and answers.
    let in_channel = json!({"groupId":jo.group,"channelId":jo.channel});
    let (_, listed) = jo.p.call("groups.private.list", &in_channel);
    let rows = listed["result"]["conversations"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(rows.len(), 1, "{listed}");
    assert_eq!(rows[0]["conversationId"], conversation);
    assert_eq!(rows[0]["unread"], 1, "{listed}");
    let at = json!({"groupId":jo.group,"conversationId":conversation});
    let (_, opened) = jo.p.call("groups.private.open", &at);
    assert_eq!(
        opened["result"]["page"]["messages"][0]["text"], "Between us",
        "{opened}"
    );
    let version = opened["result"]["audienceVersion"].clone();
    let answer = json!({"groupId":jo.group,"conversationId":conversation,
        "clientMessageId":"jo-1","text":"Thanks","mentions":[],"audienceVersion":version});
    let (_, answered) = jo.p.call("groups.private.send", &answer);
    assert_eq!(answered["result"]["receipt"]["sequence"], "2", "{answered}");

    // Sam is a member but not a reader: no row, no words, no send.
    let (_, none) = sam.p.call(
        "groups.private.list",
        &json!({"groupId":sam.group,"channelId":sam.channel}),
    );
    assert_eq!(none["result"]["conversations"], json!([]), "{none}");
    let sam_at = json!({"groupId":sam.group,"conversationId":conversation});
    let (_, refused) = sam.p.call("groups.private.open", &sam_at);
    assert_eq!(refused["error"], "not_available", "{refused}");
    let intrude = json!({"groupId":sam.group,"conversationId":conversation,
        "clientMessageId":"sam-1","text":"Let me in","mentions":[],"audienceVersion":1});
    let (_, refused) = sam.p.call("groups.private.send", &intrude);
    assert_eq!(refused["error"], "not_available", "{refused}");

    // The owner removes Jo: Jo's next open and send are refused.
    let drop_jo = json!({"groupId":group,"conversationId":conversation,"memberIds":[],
        "botIds":[],"opId":"drop-jo","audienceVersion":1});
    let (_, dropped) = h.p.call("groups.private.people", &drop_jo);
    if dropped.get("result").is_none() {
        let owner = std::mem::replace(&mut h.p, Pipe::start(h.dir.path()));
        panic!("{dropped}; owner stderr: {}", stderr_of(owner));
    }
    assert_eq!(
        dropped["result"]["conversationId"], conversation,
        "{dropped}"
    );
    let (_, refused) = jo.p.call("groups.private.open", &at);
    assert_eq!(refused["error"], "not_available", "{refused}");
    let mut late = answer.clone();
    late["clientMessageId"] = json!("jo-2");
    let (_, refused) = jo.p.call("groups.private.send", &late);
    assert!(refused.get("result").is_none(), "{refused}");
    assert!(
        ["not_available", "readers_changed", "access_denied"]
            .contains(&refused["error"].as_str().unwrap()),
        "{refused}"
    );
    let (_, gone) = jo.p.call("groups.private.list", &in_channel);
    assert_eq!(gone["result"]["conversations"], json!([]), "{gone}");

    // Cold start: a fresh owner process asks for a pass first, then reopens
    // the conversation with both replies and the same receipt.
    kill(std::mem::replace(&mut h.p, Pipe::start(h.dir.path())));
    h.p.call("hello", &json!({"version":2}));
    let (events, reply) = h.p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[channel]}),
    );
    assert_eq!(reply["error"], "pass_required", "{reply}");
    assert_eq!(needs(&events)[0]["purpose"], "open", "{events:?}");
    let open = open_pass(&h);
    assert_eq!(h.p.call("groups.pass.supply", &open).1["result"], json!({}));
    watch(&mut h.p, &group, &channel);
    let (_, reopened) = h.p.call(
        "groups.private.open",
        &json!({"groupId":group,"conversationId":conversation}),
    );
    let texts: Vec<&str> = reopened["result"]["page"]["messages"]
        .as_array()
        .unwrap_or_else(|| panic!("{reopened}"))
        .iter()
        .map(|m| m["text"].as_str().unwrap())
        .collect();
    assert_eq!(texts, ["Between us", "Thanks"], "{reopened}");
    assert_eq!(
        h.p.call("groups.private.status", &status).1["result"]["receipt"],
        receipt
    );
    for m in [jo.p, sam.p, h.p] {
        kill(m);
    }
    let _ = h.stop.send(());
}

/// Right after a hosted create the server holds no genesis: the first list
/// sends it. A watch begun before then offers nothing private, and features
/// never says `private: true` without the private methods; once the list has
/// stored the genesis, the same watch verifies and features offers them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_begun_before_the_hosted_genesis_offers_private_once_it_is_stored() {
    const PRIVATE: [&str; 9] = [
        "groups.private.channels",
        "groups.private.list",
        "groups.private.start",
        "groups.private.open",
        "groups.private.history",
        "groups.private.send",
        "groups.private.people",
        "groups.private.preview",
        "groups.private.status",
    ];
    let mut h = created().await;
    let group = h.group.clone();
    let (_, watched) = h.p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[h.channel]}),
    );
    assert!(watched["result"].is_object(), "{watched}");
    assert_eq!(watched["result"]["private"], Value::Null, "{watched}");
    let (_, before) = h.p.call("groups.features", &json!({"groupId":group}));
    let listed_before = before["result"]["methods"].as_array().unwrap();
    assert!(
        !listed_before.iter().any(|m| m == "groups.private.start"),
        "no genesis yet: {before}"
    );
    assert_ne!(before["result"]["private"], json!(true), "{before}");

    let (_, listed) = h.p.call("groups.list", &json!({}));
    assert_eq!(listed["result"]["groups"][0]["groupId"], group, "{listed}");
    let (_, after) = h.p.call("groups.features", &json!({"groupId":group}));
    assert_eq!(after["result"]["private"], json!(true), "{after}");
    let offered = methods(&mut h.p, &group);
    for m in PRIVATE {
        assert!(has(&offered, m), "{m}: {offered:?}");
    }
    let (_, channels) =
        h.p.call("groups.private.channels", &json!({"groupId":group}));
    assert!(channels["result"].is_object(), "{channels}");
    kill(h.p);
    let _ = h.stop.send(());
}

/// Admits a personal bot of the owner's through the owner's computer into
/// general: exactly one visible bot, the same on a retry.
fn personal_bot(h: &mut Hosted) -> Value {
    let at = json!({"groupId":h.group});
    let me = h.p.call("groups.info", &at).1["result"]["myMemberId"].clone();
    let (_, listed) = h.p.call("groups.personal.list", &at);
    let roster = listed["result"].clone();
    assert!(roster["snapshotId"].is_string(), "{listed}");
    let add = json!({"groupId":h.group,"channelId":h.channel,"mousseBotId":"bot-notes",
        "opId":"add-1","snapshotId":roster["snapshotId"],"rolesVersion":roster["rolesVersion"],
        "digest":"d".repeat(64),
        "admission":{"owner":me,"name":"Notes","about":"","skills":[],"grants":[]}});
    let (_, added) = h.p.call("groups.personal.add", &add);
    let bot = added["result"]["botId"].clone();
    assert!(bot.is_string(), "{added}");
    assert_eq!(
        h.p.call("groups.personal.add", &add).1["result"]["botId"],
        bot
    );
    let (_, info) = h.p.call("groups.info", &at);
    let bots = info["result"]["bots"].as_array().unwrap().clone();
    assert_eq!(bots.len(), 1, "{info}");
    assert_eq!(bots[0]["botId"], bot, "{info}");
    bot
}

/// The rights version of `bot` and the live roles version, as the owner
/// reads them now. A personal save must name both.
fn rights_version(p: &mut Pipe, group: &str, bot: &Value) -> (Value, Value) {
    let (_, rights) = p.call("groups.rights.read", &json!({"groupId":group,"botId":bot}));
    assert_eq!(rights["result"]["personal"], true, "{rights}");
    assert!(rights["result"]["rolesVersion"].is_u64(), "{rights}");
    (
        rights["result"]["version"].clone(),
        rights["result"]["rolesVersion"].clone(),
    )
}

fn answer_to(h: &mut Hosted, bot: &Value, op: &str, to: Value) -> Value {
    let (version, roles) = rights_version(&mut h.p, &h.group, bot);
    let save = json!({"groupId":h.group,"opId":op,"expectedVersion":version,"botId":bot,
        "rolesVersion":roles,"abilities":[{"abilityId":"answer","version":1,"to":to}]});
    let (_, saved) = h.p.call("groups.rights.save", &save);
    assert!(saved["result"].is_object(), "{saved}");
    assert_ne!(
        saved["result"]["version"], version,
        "a save bumps the version"
    );
    saved["result"].clone()
}

/// Agreements (`groups.rights.agree`) and receipts on a Plus-hosted Group:
/// the owner decides once, a stale version and a non-owner decide nothing,
/// a non-owner reads no receipts, the self-hosted-only owner methods stay
/// off. After an owner change, and again after the Group comes back
/// (A→B→A), a join confirms the person only: the bot answers that person
/// only once its owner agreed to the current owner's term.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_agreements_and_receipts_are_the_owners_and_end_with_an_owner_change() {
    let mut h = hosted().await;
    // This test runs long: under load past the 120 s the usual passes live,
    // and then the next call answers `pass_required` until the app renews
    // it (#202). Passes that outlast the run keep it about agreements.
    let lasting = lasting_open(h.port, 7, &h.device);
    assert_eq!(
        h.p.call("groups.pass.supply", &lasting).1["result"],
        json!({})
    );
    let mut jo = join(&mut h, 0x21, "Jo");
    let mut sam = join(&mut h, 0x22, "Sam");
    for m in [&mut jo, &mut sam] {
        let lasting = lasting_open(h.port, m.n, &m.device);
        assert_eq!(
            m.p.call("groups.pass.supply", &lasting).1["result"],
            json!({})
        );
    }
    let group = h.group.clone();
    let channel = h.channel.clone();
    let bot = personal_bot(&mut h);
    let at = json!({"groupId":group});
    let owner_id = h.p.call("groups.info", &at).1["result"]["myMemberId"].clone();
    assert!(owner_id.is_string());
    // A personal save consents to the role's members as shown, so Design is
    // granted while empty; Jo and Sam join afterwards and each join waits
    // for the owner's agreement.
    let v0 = h.p.call("groups.roles.list", &at).1["result"]["version"].clone();
    let role = json!({"groupId":group,"opId":"role-1","expectedVersion":v0,"name":"Design",
        "memberIds":[]});
    let (_, saved) = h.p.call("groups.roles.save", &role);
    let role_id = saved["result"]["roles"][0]["roleId"].clone();
    assert!(role_id.is_string(), "{saved}");
    answer_to(
        &mut h,
        &bot,
        "grant-design",
        json!([{"kind":"role","roleId":role_id}]),
    );
    let v1 = h.p.call("groups.roles.list", &at).1["result"]["version"].clone();
    let joined = json!({"groupId":group,"opId":"role-2","expectedVersion":v1,
        "roleId":role_id,"name":"Design","memberIds":[jo.id,sam.id]});
    let (_, saved) = h.p.call("groups.roles.save", &joined);
    assert!(saved["result"].is_object(), "{saved}");

    let offered = methods(&mut h.p, &group);
    for m in ["groups.rights.agree", "groups.receipts.list"] {
        assert!(has(&offered, m), "{m}: {offered:?}");
    }
    // Receipts are written and read for who may read on self-hosted Groups
    // only.
    for m in ["groups.owner.access", "groups.owner.receipt"] {
        assert!(!has(&offered, m), "{m}: {offered:?}");
    }

    let bot_at = json!({"groupId":group,"botId":bot});
    let (_, rights) = h.p.call("groups.rights.read", &bot_at);
    let waiting = rights["result"]["agreements"].as_array().unwrap().clone();
    assert_eq!(waiting.len(), 2, "{rights}");
    let of = |m: &Value| {
        waiting
            .iter()
            .find(|a| a["memberId"] == *m)
            .unwrap_or_else(|| panic!("{waiting:?}"))
            .clone()
    };
    let (for_jo, for_sam) = (of(&jo.id), of(&sam.id));
    assert_eq!(for_jo["kind"], "joined_role");
    let version = rights["result"]["version"].clone();
    let decide = |group: &str, op: &str, a: &Value, yes: bool, v: &Value| {
        json!({"groupId":group,"opId":op,"expectedVersion":v,"botId":bot,
            "agreementId":a["agreementId"],"yes":yes})
    };

    // A stale version decides nothing.
    let older = json!(version.as_u64().unwrap() - 1);
    let (_, stale) = h.p.call(
        "groups.rights.agree",
        &decide(&group, "a0", &for_jo, true, &older),
    );
    assert_eq!(stale["error"], "stale_revision", "{stale}");
    // Jo is not the bot's owner: no decision and no receipts.
    let (_, refused) = jo.p.call(
        "groups.rights.agree",
        &decide(&jo.group, "j0", &for_jo, true, &version),
    );
    assert!(refused.get("result").is_none(), "{refused}");
    let (_, refused) = jo.p.call(
        "groups.receipts.list",
        &json!({"groupId":jo.group,"botId":bot}),
    );
    assert_eq!(refused["error"], "not_available", "{refused}");

    // The owner agrees for Jo, once.
    let yes = decide(&group, "a1", &for_jo, true, &version);
    let (_, agreed) = h.p.call("groups.rights.agree", &yes);
    let left = agreed["result"]["agreements"].as_array().unwrap().clone();
    assert_eq!(left.len(), 1, "{agreed}");
    assert_eq!(left[0]["memberId"], sam.id);
    assert_eq!(
        h.p.call("groups.rights.agree", &yes).1["result"]["agreements"],
        agreed["result"]["agreements"]
    );
    assert_eq!(
        h.p.call(
            "groups.rights.agree",
            &decide(&group, "a1", &for_jo, false, &version)
        )
        .1["error"],
        "id_conflict"
    );
    let (_, receipts) = h.p.call("groups.receipts.list", &bot_at);
    assert!(receipts["result"]["receipts"].is_array(), "{receipts}");

    // The owner hands the Group to Jo: a verified change (local authority,
    // the term reported), so agree stays offered, judged in Jo's term.
    let revision = h.p.call("groups.info", &at).1["result"]["revision"].clone();
    let offer = json!({"groupId":group,"opId":"x1","expectedRevision":revision,
        "successorMemberId":jo.id});
    let (_, offer) = h.p.call("groups.transfer.offer", &offer);
    assert!(offer["result"]["transferId"].is_string(), "{offer}");
    let accept = json!({"groupId":jo.group,"opId":"t1","transferId":offer["result"]["transferId"],
        "expectedRevision":revision});
    let (_, accepted) = jo.p.call("groups.transfer.accept", &accept);
    assert_eq!(accepted["result"]["state"], "accepted", "{accepted}");
    let (_, status) = h.p.call(
        "groups.transfer.status",
        &json!({"groupId":group,"opId":"x1"}),
    );
    assert_eq!(status["result"]["state"], "committed", "{status}");
    // Sam's join, shown in the earlier term, is a decision made now in Jo's
    // term: a join's agreement names no owner term, so it is the one still
    // waiting. What waits after it is exactly Jo's term, for the bot's
    // owner to agree to; until then the bot's grants hold nothing.
    // The rights version now, read immediately before each decision.
    let current = |p: &mut Pipe| -> Value {
        let (_, read) = p.call("groups.rights.read", &bot_at);
        let v = read["result"]["version"].clone();
        assert!(v.is_u64(), "{read}");
        v
    };
    let now_version = current(&mut h.p);
    let (_, late) = h.p.call(
        "groups.rights.agree",
        &decide(&group, "late", &for_sam, true, &now_version),
    );
    let waits = late["result"]["agreements"]
        .as_array()
        .unwrap_or_else(|| panic!("{late}"))
        .clone();
    assert_eq!(waits.len(), 1, "{late}");
    assert_eq!(waits[0]["kind"], "new_group_owner", "{late}");
    assert_eq!(waits[0]["memberId"], jo.id, "{late}");
    assert_eq!(waits[0]["abilityIds"], json!(["answer"]), "{late}");
    let offered = methods(&mut h.p, &group);
    assert!(has(&offered, "groups.rights.agree"), "{offered:?}");

    // The join alone activates nothing: Sam's ask gets no reply (the
    // node may refuse the mention itself, or the reply is refused).
    let refused = sam_asks(&mut h.p, &mut sam, h.port, &group, &channel, &bot, "s2");
    assert_eq!(refused["error"], "access_denied", "{refused}");
    // Only the owner's agreement to Jo's term lets Sam be answered.
    let v = current(&mut h.p);
    let (_, office) = h.p.call(
        "groups.rights.agree",
        &decide(&group, "office-1", &waits[0], true, &v),
    );
    assert_eq!(office["result"]["agreements"], json!([]), "{office}");
    let answered = sam_asks(&mut h.p, &mut sam, h.port, &group, &channel, &bot, "s3");
    assert!(answered["result"]["sequence"].is_string(), "{answered}");

    // A→B→A: Jo hands the Group back. The owner's new term (A2) needs its
    // own agreement; Jo's term's yes is not reused.
    let at_jo = json!({"groupId":jo.group});
    let back_rev = jo.p.call("groups.info", &at_jo).1["result"]["revision"].clone();
    let (_, back) = jo.p.call(
        "groups.transfer.offer",
        &json!({"groupId":jo.group,"opId":"x2","expectedRevision":back_rev,
            "successorMemberId":owner_id}),
    );
    assert!(back["result"]["transferId"].is_string(), "{back}");
    let (_, taken) = h.p.call(
        "groups.transfer.accept",
        &json!({"groupId":group,"opId":"t2","transferId":back["result"]["transferId"],
            "expectedRevision":back_rev}),
    );
    assert_eq!(taken["result"]["state"], "accepted", "{taken}");
    let (_, returned) = jo.p.call(
        "groups.transfer.status",
        &json!({"groupId":jo.group,"opId":"x2"}),
    );
    assert_eq!(returned["result"]["state"], "committed", "{returned}");
    let refused = sam_asks(&mut h.p, &mut sam, h.port, &group, &channel, &bot, "s4");
    assert_eq!(refused["error"], "access_denied", "{refused}");
    // Sam leaves Design and joins again in A2: a new join, which waits.
    for (op, members) in [
        ("role-3", json!([jo.id])),
        ("role-4", json!([jo.id, sam.id])),
    ] {
        let v = h.p.call("groups.roles.list", &at).1["result"]["version"].clone();
        let save = json!({"groupId":group,"opId":op,"expectedVersion":v,
            "roleId":role_id,"name":"Design","memberIds":members});
        let (_, saved) = h.p.call("groups.roles.save", &save);
        assert!(saved["result"].is_object(), "{saved}");
    }
    let (_, a2) = h.p.call("groups.rights.read", &bot_at);
    let find = |kind: &str| -> Value {
        a2["result"]["agreements"]
            .as_array()
            .unwrap_or_else(|| panic!("{a2}"))
            .iter()
            .find(|x| x["kind"] == kind)
            .cloned()
            .unwrap_or_else(|| panic!("{kind}: {a2}"))
    };
    let join_a2 = find("joined_role");
    assert_eq!(join_a2["memberId"], sam.id, "{a2}");
    assert_ne!(join_a2["agreementId"], for_sam["agreementId"], "{a2}");
    let office_a2 = find("new_group_owner");
    assert_eq!(office_a2["memberId"], owner_id, "{a2}");
    assert_ne!(office_a2["agreementId"], waits[0]["agreementId"], "{a2}");
    // The join agreed in A2, alone: still no reply.
    let v = current(&mut h.p);
    let (_, joined) = h.p.call(
        "groups.rights.agree",
        &decide(&group, "join-a2", &join_a2, true, &v),
    );
    let left = joined["result"]["agreements"]
        .as_array()
        .unwrap_or_else(|| panic!("{joined}"))
        .clone();
    assert_eq!(left.len(), 1, "{joined}");
    assert_eq!(left[0]["agreementId"], office_a2["agreementId"], "{joined}");
    let refused = sam_asks(&mut h.p, &mut sam, h.port, &group, &channel, &bot, "s5");
    assert_eq!(refused["error"], "access_denied", "{refused}");
    // Only the owner's agreement to A2 lets Sam be answered.
    let v = current(&mut h.p);
    let (_, office) = h.p.call(
        "groups.rights.agree",
        &decide(&group, "office-a2", &office_a2, true, &v),
    );
    assert_eq!(office["result"]["agreements"], json!([]), "{office}");
    let answered = sam_asks(&mut h.p, &mut sam, h.port, &group, &channel, &bot, "s6");
    assert!(answered["result"]["sequence"].is_string(), "{answered}");
    for m in [jo.p, sam.p, h.p] {
        kill(m);
    }
    let _ = h.stop.send(());
}

/// Sam asks the owner's personal bot by mention and the owner's computer
/// replies to it: the reply's answer, or the node's refusal of the mention
/// itself (it never reaches the bot).
fn sam_asks(
    owner: &mut Pipe,
    sam: &mut Member,
    port: u16,
    group: &str,
    channel: &str,
    bot: &Value,
    op: &str,
) -> Value {
    let send = json!({"groupId":sam.group,"channelId":sam.channel,"clientMessageId":op,
        "text":"Notes, a summary please","mentions":[bot]});
    let (_, asked) = sam.p.call("groups.send", &send);
    let Some(mention) = asked["result"]["messageId"].as_str() else {
        return asked;
    };
    let reply = json!({"groupId":group,"botId":bot,"opId":format!("rep-{op}"),
        "channelId":channel,"text":"Here it is","replyTo":mention,"version":"0"});
    let (events, out) = owner.call("groups.bots.reply", &reply);
    if out["error"] != "pass_required" {
        return out;
    }
    // An authorized reply opens the bot's own session: its `bot` pass,
    // asked for exactly once, then the same reply. The member's own `open`
    // pass may be asked for beside it, independently: a renewal when that
    // pass nears expiry, which depends on how long the run took (#202). The
    // bot pass is never stood in for by it.
    let needed = needs(&events);
    assert!(
        needed
            .iter()
            .all(|e| matches!(e["purpose"].as_str(), Some("bot" | "open"))),
        "{events:?}"
    );
    let asked_for: Vec<&Value> = needed
        .into_iter()
        .filter(|e| e["purpose"] == "bot")
        .collect();
    assert_eq!(asked_for.len(), 1, "{events:?}");
    let bot_key =
        PublicKey::from_sec1(&hex::decode(asked_for[0]["botPublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let bot_pass = supplied(
        port,
        "bot",
        7,
        &bot_key,
        json!({"botKeyHash":asked_for[0]["botKeyHash"]}),
    );
    assert_eq!(
        owner.call("groups.pass.supply", &bot_pass).1["result"],
        json!({})
    );
    owner.call("groups.bots.reply", &reply).1
}

/// A personal bot on a Plus-hosted Group: admitted through the owner's
/// computer with one visible bot; its replies need a hosted bot pass (the
/// cached member pass is never used instead); a reply carrying the owner's
/// signed authorization is accepted; once its rights are narrowed the same
/// asker's next reply is refused and nothing is kept, while the owner may
/// still ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_personal_bot_replies_on_the_owners_authorization_until_rights_narrow() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let group = h.group.clone();
    let channel = h.channel.clone();
    let bot = personal_bot(&mut h);
    answer_to(
        &mut h,
        &bot,
        "grant-jo",
        json!([{"kind":"person","memberId":jo.id}]),
    );

    let ask = |p: &mut Pipe, group: &str, channel: &str, op: &str| {
        let send = json!({"groupId":group,"channelId":channel,"clientMessageId":op,
            "text":"Notes, a summary please","mentions":[bot]});
        p.call("groups.send", &send).1
    };
    let asked = ask(&mut jo.p, &jo.group, &jo.channel, "ask-1");
    let mention = asked["result"]["messageId"].clone();
    assert!(mention.is_string(), "{asked}");
    let reply = |op: &str, to: &Value| {
        json!({"groupId":group,"botId":bot,"opId":op,"channelId":channel,
            "text":"Here it is","replyTo":to,"version":"0"})
    };

    // No bot pass yet: asked for, even with an open pass cached.
    let (events, refused) = h.p.call("groups.bots.reply", &reply("rep-1", &mention));
    assert_eq!(refused["error"], "pass_required", "{refused}");
    let asked_for = needs(&events);
    assert!(!asked_for.is_empty(), "{events:?}");
    assert!(
        asked_for.iter().all(|e| e["purpose"] == "bot"),
        "{events:?}"
    );
    let bot_key =
        PublicKey::from_sec1(&hex::decode(asked_for[0]["botPublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let bot_pass = supplied(
        h.port,
        "bot",
        7,
        &bot_key,
        json!({"botKeyHash":asked_for[0]["botKeyHash"]}),
    );
    assert_eq!(
        h.p.call("groups.pass.supply", &bot_pass).1["result"],
        json!({})
    );

    // Authorized by the owner's device under the current rights: accepted.
    let (_, sent) = h.p.call("groups.bots.reply", &reply("rep-1", &mention));
    assert!(sent["result"]["sequence"].is_string(), "{sent}");
    let status = json!({"groupId":group,"botId":bot,"opId":"rep-1"});
    assert_eq!(
        h.p.call("groups.bots.reply.status", &status).1["result"]["state"],
        "committed"
    );

    // Narrowed: Jo may no longer ask. Jo's next mention is refused, or the
    // reply to it is, and nothing of that reply is kept.
    answer_to(&mut h, &bot, "narrow", json!([]));
    let again = ask(&mut jo.p, &jo.group, &jo.channel, "ask-2");
    match again.get("result") {
        Some(r) => {
            let (_, refused) =
                h.p.call("groups.bots.reply", &reply("rep-2", &r["messageId"]));
            assert_eq!(refused["error"], "access_denied", "{refused}");
            let gone = json!({"groupId":group,"botId":bot,"opId":"rep-2"});
            assert_eq!(
                h.p.call("groups.bots.reply.status", &gone).1["error"],
                "unknown_operation"
            );
        }
        None => assert_eq!(again["error"], "access_denied", "{again}"),
    }
    // The settled reply keeps its receipt, sent nowhere again.
    assert_eq!(
        h.p.call("groups.bots.reply", &reply("rep-1", &mention)).1["result"],
        sent["result"]
    );
    // The bot's owner may always ask it.
    let own = ask(&mut h.p, &group, &channel, "ask-3");
    let (_, answered) = h.p.call(
        "groups.bots.reply",
        &reply("rep-3", &own["result"]["messageId"]),
    );
    assert!(answered["result"]["sequence"].is_string(), "{answered}");
    kill(jo.p);
    kill(h.p);
    let _ = h.stop.send(());
}

/// Approvals on a Plus-hosted Group, from each Group's verified policy: the
/// owner, who runs a personal bot there, is asked for that bot's own pass
/// (never the member pass instead) and then lists nothing waiting; a list
/// naming a Group is refused; a member with no bot sees no card.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the approvals policy owner term: policy_local and policy_source leave group_owner_term None, so the list answers cannot_check (Requests and delegation worker fixing)"]
async fn hosted_approvals_are_offered_to_the_owner_and_list_nothing_for_a_member() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let group = h.group.clone();
    personal_bot(&mut h);
    let offered = methods(&mut h.p, &group);
    for m in [
        "groups.approvals.list",
        "groups.approvals.decide",
        "groups.approvals.revise",
        "groups.approvals.end",
    ] {
        assert!(has(&offered, m), "{m}: {offered:?}");
    }
    let (events, first) = h.p.call("groups.approvals.list", &json!({}));
    let listed = if first["error"] == "pass_required" {
        let asked = needs(&events);
        assert!(!asked.is_empty(), "{events:?}");
        assert!(asked.iter().all(|e| e["purpose"] == "bot"), "{events:?}");
        for need in asked {
            let bot_key =
                PublicKey::from_sec1(&hex::decode(need["botPublicKey"].as_str().unwrap()).unwrap())
                    .unwrap();
            let bot_pass = supplied(
                h.port,
                "bot",
                7,
                &bot_key,
                json!({"botKeyHash":need["botKeyHash"]}),
            );
            assert_eq!(
                h.p.call("groups.pass.supply", &bot_pass).1["result"],
                json!({})
            );
        }
        let (events, again) = h.p.call("groups.approvals.list", &json!({}));
        assert!(needs(&events).is_empty(), "one retry: {events:?}");
        again
    } else {
        first
    };
    assert_eq!(
        listed["result"],
        json!({"cards":[],"agreements":[]}),
        "{listed}"
    );
    assert_eq!(
        h.p.call("groups.approvals.list", &json!({"groupId":group}))
            .1["error"],
        "invalid_request"
    );
    let (_, theirs) = jo.p.call("groups.approvals.list", &json!({}));
    assert_eq!(theirs["result"]["cards"], json!([]), "{theirs}");
    kill(jo.p);
    kill(h.p);
    let _ = h.stop.send(());
}

/// Cold start: a fresh profile process holds no pass. Its first write asks
/// the parent for one (`pass.needed`) and changes nothing; one retry after
/// the supply succeeds, exactly once. The same for a joined member.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_hosted_process_asks_for_a_pass_before_any_write_and_one_retry_succeeds() {
    let mut h = hosted().await;
    let jo = join(&mut h, 0x21, "Jo");
    let (group, channel) = (h.group.clone(), h.channel.clone());
    let at = json!({"groupId":group});
    let v0 = h.p.call("groups.roles.list", &at).1["result"]["version"]
        .as_u64()
        .unwrap();
    kill(std::mem::replace(&mut h.p, Pipe::start(h.dir.path())));
    h.p.call("hello", &json!({"version":2}));

    let send = json!({"groupId":group,"channelId":channel,"clientMessageId":"cold-1",
        "text":"after a restart","mentions":[]});
    let role = json!({"groupId":group,"opId":"cold-role","expectedVersion":v0,"name":"Ops",
        "memberIds":[]});
    for (op, input) in [("groups.send", &send), ("groups.roles.save", &role)] {
        let (events, reply) = h.p.call(op, input);
        assert_eq!(reply["error"], "pass_required", "{op}: {reply}");
        let asked = needs(&events);
        assert_eq!(asked.len(), 1, "{op}: {events:?}");
        assert_eq!(asked[0]["purpose"], "open");
        assert_eq!(asked[0]["groupId"], group);
        assert_eq!(asked[0]["spaceId"], hex::encode(SPACE));
    }
    let open = open_pass(&h);
    let (events, ok) = h.p.call("groups.pass.supply", &open);
    assert_eq!(ok["result"], json!({}));
    assert!(needs(&events).is_empty(), "{events:?}");
    let (events, sent) = h.p.call("groups.send", &send);
    assert_eq!(
        sent["result"]["sequence"], "1",
        "only the retry posted: {sent}"
    );
    assert!(needs(&events).is_empty(), "{events:?}");
    let (_, saved) = h.p.call("groups.roles.save", &role);
    assert_eq!(
        saved["result"]["version"].as_u64(),
        Some(v0 + 1),
        "saved once: {saved}"
    );
    let (_, opened) =
        h.p.call("groups.open", &json!({"groupId":group,"channelId":channel}));
    assert_eq!(opened["result"]["head"], "1", "{opened}");

    // A joined member's fresh process: the same, with its own device.
    let Member {
        dir,
        group: their,
        channel: their_channel,
        p,
        ..
    } = jo;
    kill(p);
    let mut g = Pipe::start(dir.path());
    g.call("hello", &json!({"version":2}));
    let hello = json!({"groupId":their,"channelId":their_channel,"clientMessageId":"jo-cold",
        "text":"me too","mentions":[]});
    let (events, reply) = g.call("groups.send", &hello);
    assert_eq!(reply["error"], "pass_required", "{reply}");
    let asked = needs(&events);
    assert_eq!(asked.len(), 1, "{events:?}");
    assert_eq!(asked[0]["purpose"], "open");
    let device =
        PublicKey::from_sec1(&hex::decode(asked[0]["devicePublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let theirs = supplied(h.port, "open", 0x21, &device, json!({}));
    assert_eq!(g.call("groups.pass.supply", &theirs).1["result"], json!({}));
    assert_eq!(g.call("groups.send", &hello).1["result"]["sequence"], "2");
    kill(g);
    kill(h.p);
    let _ = h.stop.send(());
}

/// The `bot` pass requests among `events`.
fn bot_needs(events: &[Value]) -> Vec<&Value> {
    needs(events)
        .into_iter()
        .filter(|e| e["purpose"] == "bot")
        .collect()
}

/// The approval cards waiting for the owner, by request message ID.
fn card_ids(p: &mut Pipe) -> Vec<String> {
    let (_, listed) = p.call("groups.approvals.list", &json!({}));
    listed["result"]["cards"]
        .as_array()
        .unwrap_or_else(|| panic!("{listed}"))
        .iter()
        .map(|c| c["messageId"].as_str().unwrap().to_owned())
        .collect()
}

/// A member asks `bot` in a new private conversation; the request's message
/// ID, or `None` when the server refused the asker.
fn ask_privately(m: &mut Member, bot: &Value, op: &str, text: &str) -> Option<String> {
    let start = json!({"groupId":m.group,"channelId":m.channel,"memberIds":[],"botIds":[bot],
        "clientMessageId":op,"text":text,"mentions":[bot],"audienceVersion":1});
    let (_, started) = m.p.call("groups.private.start", &start);
    match started.get("result") {
        Some(r) => Some(
            r["receipt"]["messageId"]
                .as_str()
                .unwrap_or_else(|| panic!("{started}"))
                .to_owned(),
        ),
        None => {
            assert_eq!(started["error"], "access_denied", "{started}");
            None
        }
    }
}

/// Supplies the bot pass `need` asked for, signed by Plus for the owner.
fn supply_bot(h: &mut Hosted, need: &Value) {
    let bot_key =
        PublicKey::from_sec1(&hex::decode(need["botPublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let bot_pass = supplied(
        h.port,
        "bot",
        7,
        &bot_key,
        json!({"botKeyHash":need["botKeyHash"]}),
    );
    assert_eq!(
        h.p.call("groups.pass.supply", &bot_pass).1["result"],
        json!({})
    );
}

/// Policy reads and wakes on a Plus-hosted Group: offered with the Group's
/// policy verified (publication and receipts too); the owner's current
/// state reads; a wake nobody raised, a step for no bot of this profile and
/// a fence for another Group give nothing; and a cold process asks for the
/// member pass first, changes nothing, and one retry reads the same state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_policy_reads_and_wakes_are_offered_verified_and_fail_closed() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let group = h.group.clone();
    personal_bot(&mut h);
    let offered = methods(&mut h.p, &group);
    for m in [
        "groups.owner.current",
        "groups.owner.verified",
        "groups.wake.take",
        "groups.wake.verified",
        "groups.wake.open",
    ] {
        assert!(has(&offered, m), "{m}: {offered:?}");
    }
    for m in [
        "groups.owner.publication.lookup",
        "groups.owner.publication.commit",
        "groups.owner.receipts",
        "groups.owner.receipts.record",
    ] {
        assert!(has(&offered, m), "{m}: {offered:?}");
    }

    let at = json!({"groupId":group});
    let (_, state) = h.p.call("groups.owner.current", &at);
    assert_eq!(state["result"]["current"], true, "{state}");

    // Nothing raised, nothing for this profile's bots, another Group's
    // fence: nothing is given out.
    let (_, none) =
        h.p.call("groups.wake.take", &json!({"wakeId":"0".repeat(32)}));
    assert_eq!(none["error"], "not_available", "{none}");
    let step = json!({"groupId":group,"requestId":"1".repeat(32)});
    let (_, none) = h.p.call("groups.wake.verified", &step);
    assert!(none.get("result").is_none(), "{none}");
    let fence = json!({"group":"another","requestId":"1".repeat(32),"step":"2".repeat(64)});
    let (_, none) = h.p.call(
        "groups.wake.open",
        &json!({"groupId":group,"requestId":"1".repeat(32),"fence":fence}),
    );
    assert_eq!(none["error"], "not_available", "{none}");
    // A member's wake for a bot it does not run: nothing either.
    let theirs = json!({"groupId":jo.group,"requestId":"1".repeat(32)});
    let (_, none) = jo.p.call("groups.wake.verified", &theirs);
    assert!(none.get("result").is_none(), "{none}");

    // Cold start: the member pass is asked for and nothing is read; one
    // retry after the supply reads the same verified state.
    kill(std::mem::replace(&mut h.p, Pipe::start(h.dir.path())));
    h.p.call("hello", &json!({"version":2}));
    let (events, cold) = h.p.call("groups.owner.current", &at);
    assert_eq!(cold["error"], "pass_required", "{cold}");
    let asked = needs(&events);
    assert_eq!(asked.len(), 1, "{events:?}");
    assert_eq!(asked[0]["purpose"], "open");
    assert_eq!(asked[0]["groupId"], group);
    let open = open_pass(&h);
    assert_eq!(h.p.call("groups.pass.supply", &open).1["result"], json!({}));
    let (events, again) = h.p.call("groups.owner.current", &at);
    assert!(needs(&events).is_empty(), "one retry: {events:?}");
    assert_eq!(again["result"]["current"], true, "{again}");
    // The same state, read at another time (`now` differs).
    for field in ["group", "groupOwner", "rightsVersion", "sourceVersion"] {
        assert_eq!(again["result"][field], state["result"][field], "{field}");
    }
    kill(jo.p);
    kill(h.p);
    let _ = h.stop.send(());
}

/// The approval trigger on a Plus-hosted Group. With nothing to propose a
/// scan asks for no bot pass. A request to the owner's personal bot, with
/// the bot's own pass missing, asks for it (`pass.needed`, purpose `bot`,
/// never the member pass instead) and settles nothing; once supplied, the
/// next scan raises exactly one card, and scans after it, also after a cold
/// restart, raise no second one. A request whose asker then loses the right
/// to ask the bot raises none, for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_trigger_raises_one_card_after_the_bot_pass_and_none_once_revoked() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let mut sam = join(&mut h, 0x22, "Sam");
    let (group, channel) = (h.group.clone(), h.channel.clone());
    let bot = personal_bot(&mut h);
    answer_to(
        &mut h,
        &bot,
        "grant-both",
        json!([{"kind":"person","memberId":jo.id},{"kind":"person","memberId":sam.id}]),
    );
    // Nothing to propose: a scan asks for no bot pass.
    let (events, _) = h.p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[channel]}),
    );
    assert!(bot_needs(&events).is_empty(), "{events:?}");

    let first = ask_privately(&mut jo, &bot, "q-1", "When is the launch?").expect("Jo may ask");
    // The scan the watch runs asks for the bot's own pass and settles
    // nothing (the runner may also have scanned on the private change).
    let (events, watched) = h.p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[channel]}),
    );
    assert!(watched["result"].is_object(), "{watched}");
    let asked = bot_needs(&events);
    assert!(!asked.is_empty(), "{events:?}");
    // One bot: every request names the same one (the runner's own scan on
    // the private change may have asked too).
    assert!(asked
        .iter()
        .all(|e| e["botKeyHash"] == asked[0]["botKeyHash"]));
    let need = asked[0].clone();
    assert_eq!(need["groupId"], group);
    assert_eq!(need["spaceId"], hex::encode(SPACE));
    assert!(need["botKeyHash"].is_string() && need["botPublicKey"].is_string());
    supply_bot(&mut h, &need);

    // Recovery: the next scan raises the card, once.
    let (events, _) = h.p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[channel]}),
    );
    assert!(bot_needs(&events).is_empty(), "{events:?}");
    assert_eq!(card_ids(&mut h.p), vec![first.clone()]);
    h.p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[channel]}),
    );
    assert_eq!(card_ids(&mut h.p), vec![first.clone()], "never twice");

    // A cold restart: passes supplied again, scanned again, still one card.
    kill(std::mem::replace(&mut h.p, Pipe::start(h.dir.path())));
    h.p.call("hello", &json!({"version":2}));
    let open = open_pass(&h);
    assert_eq!(h.p.call("groups.pass.supply", &open).1["result"], json!({}));
    supply_bot(&mut h, &need);
    h.p.call("groups.list", &json!({}));
    let (events, _) = h.p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[channel]}),
    );
    assert!(needs(&events).is_empty(), "{events:?}");
    assert_eq!(card_ids(&mut h.p), vec![first.clone()], "after a restart");

    // Sam asks, then loses the right to ask the bot before the scan: no
    // card, and none on a later scan either.
    let second = ask_privately(&mut sam, &bot, "q-2", "And the menu?");
    answer_to(
        &mut h,
        &bot,
        "narrow-to-jo",
        json!([{"kind":"person","memberId":jo.id}]),
    );
    for _ in 0..2 {
        h.p.call(
            "groups.watch",
            &json!({"groupId":group,"channelIds":[channel]}),
        );
        let cards = card_ids(&mut h.p);
        assert_eq!(cards, vec![first.clone()], "{second:?}");
    }
    // Denied outright: once narrowed, Sam's next ask is refused or raises
    // nothing.
    let third = ask_privately(&mut sam, &bot, "q-3", "Is it open late?");
    h.p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[channel]}),
    );
    assert_eq!(card_ids(&mut h.p), vec![first], "{third:?}");
    kill(jo.p);
    kill(sam.p);
    kill(h.p);
    let _ = h.stop.send(());
}

// ——— Publication and the owner's receipts on a Plus-hosted Group ———

/// Desktop `stableStringify` (ASCII keys only here).
fn stable(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let fields: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), stable(&m[k])))
                .collect();
            format!("{{{}}}", fields.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(stable).collect::<Vec<_>>().join(",")),
        other => serde_json::to_string(other).unwrap(),
    }
}

/// Desktop `inputs.ts` `digest`.
fn digest(v: &Value) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(stable(v).as_bytes()))
}

/// The request a mention of `bot` in the send `op` makes (`private::request_id`).
fn request_id(handle: &str, op: &str, bot: &Value) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::new()
        .chain_update(b"mousse request v1")
        .chain_update(handle.as_bytes())
        .chain_update([0])
        .chain_update(format!("{op}:{}", bot.as_str().unwrap()).as_bytes())
        .finalize();
    hex::encode(&d[..16])
}

/// One ask of the owner's personal bot in a private conversation with it.
struct Asked {
    me: Value,
    conversation: Value,
    audience: Value,
    request: String,
}

/// The owner starts a private conversation with `bot` (once) and asks it
/// under `op`: the signed slip lands in the owner's own requests stream.
fn ask(h: &mut Hosted, bot: &Value, op: &str, conversation: Option<&Value>) -> Asked {
    let group = h.group.clone();
    let me =
        h.p.call("groups.private.channels", &json!({"groupId":group}))
            .1["result"]["memberId"]
            .clone();
    assert!(me.is_string());
    let conversation = match conversation {
        Some(c) => c.clone(),
        None => {
            let (_, preview) = h.p.call(
                "groups.private.preview",
                &json!({"groupId":group,"channelId":h.channel,"memberIds":[],"botIds":[bot]}),
            );
            let (_, started) = h.p.call(
                "groups.private.start",
                &json!({"groupId":group,"channelId":h.channel,"memberIds":[],"botIds":[bot],
                    "clientMessageId":format!("start-{op}"),"text":"Calendar","mentions":[],
                    "audienceVersion":preview["result"]["version"]}),
            );
            let c = started["result"]["conversationId"].clone();
            assert!(c.is_string(), "{started}");
            c
        }
    };
    let (_, opened) = h.p.call(
        "groups.private.open",
        &json!({"groupId":group,"conversationId":conversation}),
    );
    let audience = opened["result"]["audienceVersion"].clone();
    let (_, asked) = h.p.call(
        "groups.private.send",
        &json!({"groupId":group,"conversationId":conversation,"clientMessageId":op,
            "text":"Notes, am I free at three?","mentions":[bot],"audienceVersion":audience}),
    );
    assert!(asked["result"]["receipt"].is_object(), "{asked}");
    Asked {
        me,
        conversation,
        audience,
        request: request_id(&group, op, bot),
    }
}

/// The owner's live rights and source versions (`groups.owner.current`).
fn versions(p: &mut Pipe, group: &str) -> (Value, Value) {
    let (_, state) = p.call("groups.owner.current", &json!({"groupId":group}));
    assert_eq!(state["result"]["current"], true, "{state}");
    (
        state["result"]["rightsVersion"].clone(),
        state["result"]["sourceVersion"].clone(),
    )
}

fn record_of(group: &str, op: &str, a: &Asked, bot: &Value, v: &(Value, Value)) -> Value {
    json!({"groupId":group,"opId":op,"receipt":{
        "group":group,"requestId":a.request,"step":a.request,"asker":a.me,"botIds":[bot],
        "audienceVersion":a.audience,"rightsVersion":v.0,"sourceVersion":v.1,
        "ability":"answer","result":"done"}})
}

/// The answer's commit for the ask `a`, fenced at the versions `v`.
fn commit_of(group: &str, a: &Asked, bot: &Value, v: &(Value, Value)) -> (Value, Value) {
    let fence = json!({"group":group,"requestId":a.request,"step":a.request,
        "audienceVersion":a.audience,"sourceVersion":v.1,"rightsVersion":v.0,
        "route":{"do":"go","place":a.conversation,"readers":[a.me],"botIds":[bot]}});
    let message = json!({"kind":"answer","result":{"text":"Yes, free at three"}});
    let op = digest(&json!([
        "group-ability",
        group,
        a.request,
        a.request,
        "answer"
    ]));
    let legacy = digest(&json!([
        "group-ability",
        group,
        a.request,
        a.request,
        "reply"
    ]));
    let commitment = digest(&json!({"fence":fence,"message":message}));
    (
        json!({"opId":op,"commitment":commitment,"fence":fence,"message":message,
            "legacyOpId":legacy}),
        json!({"opId":op,"commitment":commitment}),
    )
}

const PUBLISHED: [&str; 4] = [
    "groups.owner.publication.lookup",
    "groups.owner.publication.commit",
    "groups.owner.receipts",
    "groups.owner.receipts.record",
];

/// Publication and the owner's receipts on a Plus-hosted Group, through the
/// same native code as a self-hosted one: offered to the owner; a failed
/// receipt or stale publication stores and sends nothing, and the recovery
/// under the same opId is stored once, every retry giving the first result;
/// a fresh process asks for its pass before any write and then reads both
/// back unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_receipts_and_publications_are_stored_once_and_survive_a_restart() {
    let mut h = hosted().await;
    let group = h.group.clone();
    let channel = h.channel.clone();
    let bot = personal_bot(&mut h);
    let offered = methods(&mut h.p, &group);
    for m in PUBLISHED {
        assert!(has(&offered, m), "{m}: {offered:?}");
    }
    let a = ask(&mut h, &bot, "ask-1", None);
    let v = versions(&mut h.p, &group);
    let rows_at = json!({"groupId":group,"botId":bot});

    // A receipt at versions that moved fails and stores nothing.
    let stale_v = (json!("0".repeat(64)), v.1.clone());
    let (_, failed) = h.p.call(
        "groups.owner.receipts.record",
        &record_of(&group, "receipt-1", &a, &bot, &stale_v),
    );
    assert_eq!(failed["error"], "cannot_check", "{failed}");
    let (_, rows) = h.p.call("groups.owner.receipts", &rows_at);
    assert_eq!(rows["result"]["records"], json!([]), "{rows}");
    // The recovery under the same opId: stored once; a retry (a lost
    // reply) gives the first row.
    let record = record_of(&group, "receipt-1", &a, &bot, &v);
    let (_, row) = h.p.call("groups.owner.receipts.record", &record);
    assert_eq!(row["result"]["botId"], bot, "{row}");
    assert_eq!(row["result"]["receipt"]["requestId"], a.request);
    let row = row["result"].clone();
    assert_eq!(
        h.p.call("groups.owner.receipts.record", &record).1["result"],
        row
    );
    // Another receipt under that opId is a conflict, not a second row.
    let mut other = record.clone();
    other["receipt"]["result"] = json!("refused");
    assert_eq!(
        h.p.call("groups.owner.receipts.record", &other).1["error"],
        "id_conflict"
    );
    let (_, rows) = h.p.call("groups.owner.receipts", &rows_at);
    assert_eq!(rows["result"]["records"], json!([row.clone()]), "{rows}");

    // A publication fenced at moved versions is stale and sends nothing.
    let (commit, receipt) = commit_of(&group, &a, &bot, &v);
    let lookup = json!({"groupId":group,"opId":receipt["opId"]});
    assert_eq!(
        h.p.call("groups.owner.publication.lookup", &lookup).1["result"],
        "absent"
    );
    let (stale, _) = commit_of(&group, &a, &bot, &stale_v);
    assert_eq!(
        h.p.call("groups.owner.publication.commit", &stale).1["result"],
        "stale"
    );
    assert_eq!(
        h.p.call("groups.owner.publication.lookup", &lookup).1["result"],
        "absent"
    );
    // The recovery publishes once; a retry gives the first receipt.
    let (_, published) = h.p.call("groups.owner.publication.commit", &commit);
    assert_eq!(published["result"], receipt, "{published}");
    assert_eq!(
        h.p.call("groups.owner.publication.commit", &commit).1["result"],
        receipt
    );
    assert_eq!(
        h.p.call("groups.owner.publication.lookup", &lookup).1["result"],
        receipt
    );
    // The stale fence under the same opId now meets the stored one.
    assert_eq!(
        h.p.call("groups.owner.publication.commit", &stale).1["error"],
        "id_conflict"
    );
    // Exactly one reply was sent into the conversation for that opId.
    let (_, opened) = h.p.call(
        "groups.private.open",
        &json!({"groupId":group,"conversationId":a.conversation}),
    );
    let answers = opened["result"]["page"]["messages"]
        .as_array()
        .unwrap_or_else(|| panic!("{opened}"))
        .iter()
        .filter(|m| m["text"] == "Yes, free at three")
        .count();
    assert_eq!(answers, 1, "{opened}");

    // A fresh process: the pass first, before any write; then the same.
    kill(std::mem::replace(&mut h.p, Pipe::start(h.dir.path())));
    h.p.call("hello", &json!({"version":2}));
    let (events, reply) = h.p.call("groups.owner.receipts.record", &record);
    assert_eq!(reply["error"], "pass_required", "{reply}");
    assert_eq!(needs(&events)[0]["purpose"], "open", "{events:?}");
    let (events, reply) = h.p.call("groups.owner.publication.lookup", &lookup);
    assert_eq!(reply["error"], "pass_required", "{reply}");
    assert_eq!(needs(&events)[0]["purpose"], "open", "{events:?}");
    let open = open_pass(&h);
    assert_eq!(h.p.call("groups.pass.supply", &open).1["result"], json!({}));
    watch(&mut h.p, &group, &channel);
    let (_, rows) = h.p.call("groups.owner.receipts", &rows_at);
    assert_eq!(rows["result"]["records"], json!([row.clone()]), "{rows}");
    assert_eq!(
        h.p.call("groups.owner.receipts.record", &record).1["result"],
        row
    );
    assert_eq!(
        h.p.call("groups.owner.publication.lookup", &lookup).1["result"],
        receipt
    );
    assert_eq!(
        h.p.call("groups.owner.publication.commit", &commit).1["result"],
        receipt
    );
    kill(h.p);
    let _ = h.stop.send(());
}

/// Who may write them on a Plus-hosted Group: a member who is not the bot's
/// owner gets neither a receipt nor a publication of the owner's request,
/// nor reads the owner's publication; once the bot's rights are narrowed a
/// receipt or publication at the earlier versions is refused and what was
/// stored stays; a member who left the Group writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_receipts_and_publications_refuse_others_and_end_with_revoked_rights() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let group = h.group.clone();
    let bot = personal_bot(&mut h);
    let a = ask(&mut h, &bot, "ask-1", None);
    let v = versions(&mut h.p, &group);
    let record = record_of(&group, "receipt-1", &a, &bot, &v);
    let (_, row) = h.p.call("groups.owner.receipts.record", &record);
    assert_eq!(row["result"]["botId"], bot, "{row}");
    let row = row["result"].clone();
    let (commit, receipt) = commit_of(&group, &a, &bot, &v);
    assert_eq!(
        h.p.call("groups.owner.publication.commit", &commit).1["result"],
        receipt
    );

    // Jo is a member but not the bot's owner and never asked: no receipt,
    // no publication, and the owner's publication is not Jo's to read.
    let theirs = record_of(&jo.group, "jo-receipt", &a, &bot, &v);
    let (_, refused) = jo.p.call("groups.owner.receipts.record", &theirs);
    assert!(refused.get("result").is_none(), "{refused}");
    let (jo_commit, _) = commit_of(&jo.group, &a, &bot, &v);
    let (_, refused) = jo.p.call("groups.owner.publication.commit", &jo_commit);
    assert!(refused.get("result").is_none(), "{refused}");
    let (_, unseen) = jo.p.call(
        "groups.owner.publication.lookup",
        &json!({"groupId":jo.group,"opId":receipt["opId"]}),
    );
    assert_ne!(unseen["result"], receipt, "{unseen}");
    let (_, rows) = jo.p.call(
        "groups.owner.receipts",
        &json!({"groupId":jo.group,"botId":bot}),
    );
    assert_eq!(rows["result"]["records"], json!([]), "{rows}");

    // The owner asks again while allowed, then narrows the bot's rights:
    // a receipt or publication for that ask at the earlier versions is
    // refused; what was stored stays.
    let b = ask(&mut h, &bot, "ask-2", Some(&a.conversation));
    let at = json!({"groupId":group});
    // Narrowed to Jo alone: the owner may no longer ask, and the state
    // still verifies, so the earlier fence is stale (not unverifiable).
    answer_to(
        &mut h,
        &bot,
        "narrow",
        json!([{"kind":"person","memberId":jo.id}]),
    );
    let now_v = versions(&mut h.p, &group);
    assert_ne!(now_v.0, v.0, "narrowing moves the rights version");
    let (_, refused) = h.p.call(
        "groups.owner.receipts.record",
        &record_of(&group, "receipt-2", &b, &bot, &v),
    );
    assert_eq!(refused["error"], "cannot_check", "{refused}");
    let (late, _) = commit_of(&group, &b, &bot, &v);
    let (_, stale) = h.p.call("groups.owner.publication.commit", &late);
    assert_eq!(stale["result"], "stale", "{stale}");
    let rows_at = json!({"groupId":group,"botId":bot});
    let (_, rows) = h.p.call("groups.owner.receipts", &rows_at);
    assert_eq!(rows["result"]["records"], json!([row.clone()]), "{rows}");
    assert_eq!(
        h.p.call("groups.owner.receipts.record", &record).1["result"],
        row
    );

    // Jo leaves the Group: nothing of Jo's is written there any more.
    let revision = h.p.call("groups.info", &at).1["result"]["revision"].clone();
    let leave = json!({"groupId":jo.group,"opId":"leave-jo","expectedRevision":revision});
    let (_, left) = jo.p.call("groups.leave", &leave);
    assert!(left["result"]["revision"].is_string(), "{left}");
    let (_, refused) = jo.p.call("groups.owner.receipts.record", &theirs);
    assert!(refused.get("result").is_none(), "{refused}");
    let (_, refused) = jo.p.call("groups.owner.publication.commit", &jo_commit);
    assert!(refused.get("result").is_none(), "{refused}");
    let offered = methods(&mut h.p, &group);
    for m in PUBLISHED {
        assert!(has(&offered, m), "{m}: {offered:?}");
    }
    for m in [jo.p, h.p] {
        kill(m);
    }
    let _ = h.stop.send(());
}

/// Keys as a reader's own client gets them: the members' vouched devices
/// and the bots whose bindings verify.
struct Book {
    devices: Vec<(Id, PublicKey)>,
    bots: Vec<(Id, PublicKey)>,
}

impl spaces_core::wire::requests::Keys for Book {
    fn person(&self, member: Id) -> Vec<PublicKey> {
        self.devices
            .iter()
            .filter(|(m, _)| *m == member)
            .map(|(_, k)| *k)
            .collect()
    }
    fn bot(&self, bot: Id) -> Option<PublicKey> {
        self.bots.iter().find(|(b, _)| *b == bot).map(|(_, k)| *k)
    }
}

/// A 32-byte secret a profile keeps in `client.sqlite`. Read only once its
/// client has stopped: a running one holds the database exclusively.
fn secret(dir: &Path, query: &str, arg: Option<Id>) -> SoftwareKey {
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let raw: [u8; 32] = match arg {
        Some(a) => db.query_row(query, [a], |r| r.get(0)),
        None => db.query_row(query, [], |r| r.get(0)),
    }
    .unwrap();
    SoftwareKey::from_secret_bytes(&raw).unwrap()
}

/// The owner's device, read from its profile once its client has stopped.
fn owner_device(dir: &Path) -> SoftwareKey {
    secret(
        dir,
        "SELECT secret FROM hosted WHERE secret IS NOT NULL",
        None,
    )
}

/// The key a profile keeps for the bot it registered.
fn bot_secret(dir: &Path, bot: Id) -> SoftwareKey {
    secret(
        dir,
        "SELECT secret FROM bot_keys WHERE bot=? AND secret IS NOT NULL",
        Some(bot),
    )
}

/// The managed node at `port`, trusted through its private root `ca`.
fn managed_endpoint(port: u16, ca: &[u8]) -> spaces_client::Endpoint {
    spaces_client::Endpoint {
        address: spaces_client::Address::Name {
            host: "localhost".into(),
            port,
        },
        trust: Trust::WebPki {
            spki: None,
            roots: Some(vec![ca.to_vec()]),
        },
        server: key(1).public_key(),
        declare_features: true,
        reach: spaces_client::Reach::Any,
    }
}

/// What the owner's device reads, on an open pass of its own, through the
/// managed passthrough: `private.devices`, then `bot.keys` for every live
/// bot in the directory. Also its member ID.
async fn owner_book(device: &SoftwareKey, port: u16, ca: &[u8]) -> (Book, Id) {
    let (pass, _) = pass(&issuer(), &device.public_key(), "open", 120_000);
    let mut c = managed_endpoint(port, ca)
        .open_managed(device, SPACE, hex::decode(pass).unwrap())
        .await
        .unwrap();
    let d = c.group_directory().await.unwrap();
    let general = d.channels.iter().find(|c| c.is_general).unwrap().id;
    let mut members: Vec<Id> = d.members.iter().map(|m| m.id).collect();
    members.sort_unstable();
    members.dedup();
    let devices = c.member_device_keys(&members, general).await.unwrap();
    let live: Vec<(Id, Id)> = d
        .bots
        .iter()
        .filter(|b| !b.inactive)
        .map(|b| (b.id, b.owner_member_id))
        .collect();
    let mut asked: Vec<Id> = live.iter().map(|(b, _)| *b).collect();
    asked.sort_unstable();
    let bots = c.bot_keys(&asked, general, &live, &devices).await.unwrap();
    (Book { devices, bots }, d.my_member_id)
}

fn hex_id(v: &Value) -> Id {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn register_bot(m: &mut Member, op: &str, name: &str) -> Id {
    let revision =
        m.p.call("groups.info", &json!({"groupId":m.group})).1["result"]["revision"].clone();
    let (_, r) = m.p.call(
        "groups.bots.register",
        &json!({"groupId":m.group,"opId":op,"expectedRevision":revision,"name":name}),
    );
    hex_id(&r["result"]["botId"])
}

/// Cross-member bot keys through the managed passthrough, as on Plus: Jo's
/// client binds the bots Jo registers and the owner's device reads and
/// checks them; a read taken before a removal no longer verifies after it;
/// the bindings outlast a node restart; and revoking the runner device ends
/// its bot's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_bot_keys_are_discovered_across_members_and_end_with_removal_or_revocation() {
    use spaces_core::wire::requests::{
        link, resource, verify_chain, Keys, Move, Slip, Step, Values,
    };
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let jo_member = hex_id(&jo.id);
    let first = register_bot(&mut jo, "bot-1", "First");
    let second = register_bot(&mut jo, "bot-2", "Second");
    let (_, devices) = jo.p.call(
        "groups.devices",
        &json!({"action":"list","groupId":jo.group}),
    );
    let jo_device = hex_id(
        &devices["result"]["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["current"] == true)
            .unwrap_or_else(|| panic!("{devices}"))["deviceId"],
    );

    // The clients hold their profiles' databases exclusively: stop them,
    // then read the keys this test signs with. From here on the test acts
    // through sessions of its own, as those devices.
    kill(h.p);
    kill(jo.p);
    let owner = owner_device(h.dir.path());
    let jo_key = secret(
        jo.dir.path(),
        "SELECT secret FROM joins WHERE secret IS NOT NULL",
        None,
    );
    let first_key = bot_secret(jo.dir.path(), first);
    let second_key = bot_secret(jo.dir.path(), second);

    // Discovery: the owner's device reads both of Jo's bots, bound by Jo's
    // runner device and checked against Jo's vouched devices.
    let ca = fs::read(h.dir.path().join("hosted.der")).unwrap();
    let (before, me) = owner_book(&owner, h.port, &ca).await;
    assert_eq!(before.bot(first), Some(first_key.public_key()));
    assert_eq!(before.bot(second), Some(second_key.public_key()));
    assert!(!before.person(jo_member).is_empty());

    // A chain the first bot signed: the owner asked it; it passed on.
    let slip = Slip {
        group: SPACE,
        request: [9; 16],
        asker: me,
        bot: first,
        place: [5; 16],
        question: [6; 16],
        at: 1,
    }
    .signed_with(&owner)
    .unwrap();
    let res = resource("calendar");
    let steps = vec![Step {
        group: SPACE,
        request: [9; 16],
        previous: link(&slip),
        action: Move::Pass {
            from: first,
            to: second,
            ability: "free_busy".into(),
            resource: res,
            input: Values::default().digest(SPACE, [9; 16], "free_busy", &res),
        },
    }
    .signed_with(&first_key)
    .unwrap()];
    assert!(verify_chain(&slip, &steps, &before).is_ok());

    // Jo removes the first bot: a fresh read has no key for it, so the
    // chain the earlier (now stale) read accepted no longer verifies.
    let mut claim = claims(
        &issuer(),
        &key(1).public_key(),
        1,
        &jo_key.public_key(),
        "open",
        120_000,
    );
    claim.person_ref = [0x21; 32];
    claim.endpoint_ref = [0x21; 32];
    let mut as_jo = managed_endpoint(h.port, &ca)
        .open_managed(
            &jo_key,
            SPACE,
            hex::decode(sign(&issuer(), claim).0).unwrap(),
        )
        .await
        .unwrap();
    as_jo
        .command([0x7d; 16], spaces_core::wire::Action::RemoveBot(first))
        .await
        .unwrap();
    drop(as_jo);
    let (after, _) = owner_book(&owner, h.port, &ca).await;
    assert_eq!(after.bot(first), None);
    assert!(after.bot(second).is_some());
    assert!(verify_chain(&slip, &steps, &after).is_err());

    // A node restart (a new port and root) keeps the second bot's binding.
    let stop = std::mem::replace(&mut h.stop, tokio::sync::oneshot::channel().0);
    let _ = stop.send(());
    (&mut h.node).await.unwrap();
    let (port, ca, stop, node) = serve_node(&h._data.path().join("managed"), SPACE).await;
    h.stop = stop;
    h.node = node;
    let (restarted, _) = owner_book(&owner, port, &ca).await;
    assert_eq!(restarted.bot(second), Some(second_key.public_key()));
    assert_eq!(restarted.bot(first), None);

    // The owner revokes Jo's runner device: its bot has no key any more.
    let (pass, _) = pass(&issuer(), &owner.public_key(), "open", 120_000);
    let mut c = managed_endpoint(port, &ca)
        .open_managed(&owner, SPACE, hex::decode(pass).unwrap())
        .await
        .unwrap();
    c.command(
        [0x7e; 16],
        spaces_core::wire::Action::Revoke {
            member: jo_member,
            device: jo_device,
        },
    )
    .await
    .unwrap();
    drop(c);
    let (revoked, _) = owner_book(&owner, port, &ca).await;
    assert_eq!(revoked.bot(second), None);
    assert!(revoked.person(jo_member).is_empty());

    let _ = h.stop.send(());
}

/// Rows of `table` in the profile's `client.sqlite`; 0 when it was never
/// made.
fn rows(dir: &Path, table: &str) -> i64 {
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let made: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
            [table],
            |r| r.get(0),
        )
        .unwrap();
    if !made {
        return 0;
    }
    db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

/// Stops `h`'s client (it holds `client.sqlite` exclusively while it runs),
/// runs `f` on the closed profile folder, then starts a fresh, cold client
/// (a new hello, no pass in memory) in its place.
fn offline<T>(h: &mut Hosted, f: impl FnOnce(&Path) -> T) -> T {
    let _ = h.p.0.kill();
    let _ = h.p.0.wait();
    let out = f(h.dir.path());
    h.p = Pipe::start(h.dir.path());
    h.p.call("hello", &json!({"version":2}));
    out
}

/// A cold process on a Plus-hosted Group holds no pass. A new receipt, a new
/// publication, a journal append and a wake open each answer
/// `pass_required` with one `pass.needed` (purpose `open`) and write
/// nothing: no receipt row, no publication, no journal record, no
/// single-use open, no bot binding. With the pass supplied, the same
/// receipt and publication go through once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_hosted_process_writes_nothing_for_owner_writes_before_its_pass() {
    let mut h = hosted().await;
    let group = h.group.clone();
    let channel = h.channel.clone();
    let bot = personal_bot(&mut h);
    let a = ask(&mut h, &bot, "ask-cold", None);
    let v = versions(&mut h.p, &group);
    let record = record_of(&group, "receipt-cold", &a, &bot, &v);
    let (commit, receipt) = commit_of(&group, &a, &bot, &v);
    let lookup = json!({"groupId":group,"opId":receipt["opId"]});
    let rows_at = json!({"groupId":group,"botId":bot});
    let action = "ab".repeat(32);
    let append = json!({"groupId":group,"id":action,
        "next":{"digest":"d1","attempt":"a1"}});
    let journal = json!({"groupId":group,"id":action});
    // A well-formed fence (its step a 32-byte hash): wake.open checks the
    // input's shape first, then asks for the pass before reading the step.
    let fence = json!({"group":group,"requestId":a.request,"step":"5".repeat(64)});
    let open = json!({"groupId":group,"requestId":a.request,"fence":fence});
    // Read while the client is stopped; the client after it is cold.
    let binds = offline(&mut h, |dir| rows(dir, "bot_key_binds"));
    for (op, input) in [
        ("groups.owner.receipts.record", &record),
        ("groups.owner.publication.commit", &commit),
        ("groups.owner.journal.append", &append),
        ("groups.wake.open", &open),
    ] {
        let (events, reply) = h.p.call(op, input);
        assert_eq!(reply["error"], "pass_required", "{op}: {reply}");
        let asked = needs(&events);
        assert_eq!(asked.len(), 1, "{op}: {events:?}");
        assert_eq!(asked[0]["purpose"], "open", "{op}");
        assert_eq!(asked[0]["groupId"], group, "{op}");
    }
    let (opens, bound) = offline(&mut h, |dir| {
        (rows(dir, "group_opens"), rows(dir, "bot_key_binds"))
    });
    assert_eq!(opens, 0, "no open recorded");
    assert_eq!(bound, binds, "no binding");

    let pass = open_pass(&h);
    assert_eq!(h.p.call("groups.pass.supply", &pass).1["result"], json!({}));
    watch(&mut h.p, &group, &channel);
    let (_, stored) = h.p.call("groups.owner.receipts", &rows_at);
    assert_eq!(stored["result"]["records"], json!([]), "{stored}");
    assert_eq!(
        h.p.call("groups.owner.publication.lookup", &lookup).1["result"],
        "absent"
    );
    assert_eq!(
        h.p.call("groups.owner.journal.read", &journal).1["result"],
        json!({})
    );
    // The retry: each stored once.
    let (_, row) = h.p.call("groups.owner.receipts.record", &record);
    assert_eq!(row["result"]["receipt"]["requestId"], a.request, "{row}");
    let (_, stored) = h.p.call("groups.owner.receipts", &rows_at);
    assert_eq!(stored["result"]["records"], json!([row["result"]]));
    assert_eq!(
        h.p.call("groups.owner.publication.commit", &commit).1["result"],
        receipt
    );
    assert_eq!(
        h.p.call("groups.owner.journal.append", &append).1["result"],
        json!({"accepted":true})
    );
    kill(h.p);
    let _ = h.stop.send(());
}

/// The `groups.changed` approvals notices for `group` among `events`.
fn approvals_changed<'a>(events: &'a [Value], group: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|e| {
            e["ev"] == "groups.changed" && e["what"] == "approvals" && e["groupId"] == group
        })
        .collect()
}

/// Supplying a `bot` pass rescans that Group's pending approvals at once. A
/// request to the owner's personal bot waits while the bot has no pass; on a
/// cold process with no watch, the approvals list asks for the bot's pass;
/// the supply alone raises the card (no private change, no watch), exactly
/// once: the same pass supplied again raises nothing more. A refused supply
/// (a key this profile does not run) scans nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supplying_a_bot_pass_raises_the_waiting_card_once_without_a_watch() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let group = h.group.clone();
    let bot = personal_bot(&mut h);
    answer_to(
        &mut h,
        &bot,
        "grant-jo",
        json!([{"kind":"person","memberId":jo.id}]),
    );
    let first = ask_privately(&mut jo, &bot, "q-1", "When is the launch?").expect("Jo may ask");

    // A cold process: no pass, no watch.
    kill(std::mem::replace(&mut h.p, Pipe::start(h.dir.path())));
    h.p.call("hello", &json!({"version":2}));
    let open = open_pass(&h);
    assert_eq!(h.p.call("groups.pass.supply", &open).1["result"], json!({}));
    let (events, listed) = h.p.call("groups.approvals.list", &json!({}));
    assert_eq!(listed["error"], "pass_required", "{listed}");
    let asked = bot_needs(&events);
    assert!(!asked.is_empty(), "{events:?}");
    let need = asked[0].clone();
    assert_eq!(need["groupId"], group);

    // Refused: a pass for a key this profile does not run scans nothing.
    let mut stranger = need.clone();
    stranger["botKeyHash"] = json!("ee".repeat(32));
    let bot_key =
        PublicKey::from_sec1(&hex::decode(need["botPublicKey"].as_str().unwrap()).unwrap())
            .unwrap();
    let wrong = supplied(
        h.port,
        "bot",
        7,
        &bot_key,
        json!({"botKeyHash":stranger["botKeyHash"]}),
    );
    let (events, refused) = h.p.call("groups.pass.supply", &wrong);
    assert!(refused.get("result").is_none(), "{refused}");
    assert!(approvals_changed(&events, &group).is_empty(), "{events:?}");

    // Accepted: the supply alone raises the card.
    let right = supplied(
        h.port,
        "bot",
        7,
        &bot_key,
        json!({"botKeyHash":need["botKeyHash"]}),
    );
    let (events, ok) = h.p.call("groups.pass.supply", &right);
    assert_eq!(ok["result"], json!({}), "{ok}");
    assert_eq!(approvals_changed(&events, &group).len(), 1, "{events:?}");
    assert_eq!(card_ids(&mut h.p), vec![first.clone()]);

    // Again: nothing more is raised.
    let (events, ok) = h.p.call("groups.pass.supply", &right);
    assert_eq!(ok["result"], json!({}), "{ok}");
    assert!(approvals_changed(&events, &group).is_empty(), "{events:?}");
    assert_eq!(card_ids(&mut h.p), vec![first], "exactly once");
    kill(jo.p);
    kill(h.p);
    let _ = h.stop.send(());
}

/// The handlers themselves refuse a member for a bot they do not own, on a
/// Plus-hosted Group where both methods are offered to every member: Jo,
/// allowed to ask the owner's bot, asks it in a conversation of Jo's own
/// (the slip lands in Jo's requests stream) and fences exactly that step,
/// yet neither publishes an answer for the bot nor records its receipt,
/// and nothing reaches the conversation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_publication_and_receipts_refuse_a_member_for_a_bot_they_do_not_own() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let bot = personal_bot(&mut h);
    answer_to(
        &mut h,
        &bot,
        "grant-jo",
        json!([{"kind":"person","memberId":jo.id}]),
    );
    let offered = methods(&mut jo.p, &jo.group);
    for m in PUBLISHED {
        assert!(has(&offered, m), "{m}: {offered:?}");
    }

    let start = json!({"groupId":jo.group,"channelId":jo.channel,"memberIds":[],"botIds":[bot],
        "clientMessageId":"jo-ask","text":"Notes, when is the launch?","mentions":[bot],
        "audienceVersion":1});
    let (_, started) = jo.p.call("groups.private.start", &start);
    let conversation = started["result"]["conversationId"].clone();
    assert!(conversation.is_string(), "{started}");
    let at = json!({"groupId":jo.group,"conversationId":conversation});
    let (_, opened) = jo.p.call("groups.private.open", &at);
    let audience = opened["result"]["audienceVersion"].clone();
    // Who reads it: the conversation's row in `groups.private.list`.
    let (_, listed) = jo.p.call(
        "groups.private.list",
        &json!({"groupId":jo.group,"channelId":jo.channel}),
    );
    let row = listed["result"]["conversations"]
        .as_array()
        .unwrap_or_else(|| panic!("{listed}"))
        .iter()
        .find(|c| c["conversationId"] == conversation)
        .unwrap_or_else(|| panic!("{listed}"))
        .clone();
    let readers: Vec<Value> = row["audience"]["readers"]
        .as_array()
        .unwrap_or_else(|| panic!("{row}"))
        .iter()
        .map(|r| r["memberId"].clone())
        .collect();
    let request = request_id(&jo.group, "jo-ask", &bot);
    let v = versions(&mut jo.p, &jo.group);

    // A fence for exactly this step and these readers: not Jo's to publish.
    let fence = json!({"group":jo.group,"requestId":request,"step":request,
        "audienceVersion":audience,"sourceVersion":v.1,"rightsVersion":v.0,
        "route":{"do":"go","place":conversation,"readers":readers,"botIds":[bot]}});
    let message = json!({"kind":"answer","result":{"text":"Launch is Friday"}});
    let op = digest(&json!([
        "group-ability",
        jo.group,
        request,
        request,
        "answer"
    ]));
    let legacy = digest(&json!([
        "group-ability",
        jo.group,
        request,
        request,
        "reply"
    ]));
    let commitment = digest(&json!({"fence":fence,"message":message}));
    let commit = json!({"opId":op,"commitment":commitment,"fence":fence,"message":message,
        "legacyOpId":legacy});
    let (_, refused) = jo.p.call("groups.owner.publication.commit", &commit);
    assert_eq!(refused["error"], "not_available", "{refused}");
    let lookup = json!({"groupId":jo.group,"opId":op});
    assert_eq!(
        jo.p.call("groups.owner.publication.lookup", &lookup).1["result"],
        "absent"
    );

    let record = json!({"groupId":jo.group,"opId":"jo-receipt","receipt":{
        "group":jo.group,"requestId":request,"step":request,"asker":jo.id,"botIds":[bot],
        "audienceVersion":audience,"rightsVersion":v.0,"sourceVersion":v.1,
        "ability":"answer","result":"done"}});
    let (_, refused) = jo.p.call("groups.owner.receipts.record", &record);
    assert_eq!(refused["error"], "not_available", "{refused}");
    let (_, rows) = jo.p.call(
        "groups.owner.receipts",
        &json!({"groupId":jo.group,"botId":bot}),
    );
    assert_eq!(rows["result"]["records"], json!([]), "{rows}");

    // Nothing but Jo's question is in the conversation.
    let (_, after) = jo.p.call("groups.private.open", &at);
    let texts: Vec<&str> = after["result"]["page"]["messages"]
        .as_array()
        .unwrap_or_else(|| panic!("{after}"))
        .iter()
        .map(|m| m["text"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(texts, ["Notes, when is the launch?"], "{after}");
    for m in [jo.p, h.p] {
        kill(m);
    }
    let _ = h.stop.send(());
}

/// Row counts of every table with rows in the profile's `client.sqlite`, to
/// show a call wrote nothing. Tables are made when they are first read.
fn table_rows(dir: &Path) -> Vec<(String, i64)> {
    let db = rusqlite::Connection::open(dir.join("client.sqlite")).unwrap();
    let names: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    names
        .into_iter()
        .map(|n| {
            let c = db
                .query_row(&format!("SELECT count(*) FROM \"{n}\""), [], |r| r.get(0))
                .unwrap();
            (n, c)
        })
        .filter(|(_, c)| *c > 0)
        .collect()
}

/// An owner `open` pass for `h`'s device that lives `lifetime` ms.
fn open_pass_for(h: &Hosted, lifetime: u64) -> Value {
    let (bytes, expires) = pass(&issuer(), &h.device, "open", lifetime);
    json!({"spaceId":hex::encode(SPACE),"purpose":"open",
        "origin":format!("https://localhost:{}",h.port),
        "serverKey":hex::encode(key(1).public_key().as_bytes()),"pass":bytes,"expires":expires})
}

/// `groups.owner.session {groupId}` on a Plus-hosted Group keeps the member
/// challenge explicit. A cold process answers `pass_required` with exactly
/// one `pass.needed` (purpose `open`) and writes nothing; one retry after the
/// supply answers the session. Once the pass is too close to expiry, the
/// next call answers `pass_required` again (never `cannot_check`), and the
/// renewal's one retry answers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_owner_session_asks_for_its_pass_cold_and_after_expiry() {
    let mut h = hosted().await;
    let group = h.group.clone();
    let at = json!({"groupId":group});
    let me = h.p.call("groups.info", &at).1["result"]["myMemberId"].clone();
    assert!(me.is_string());

    // Cold: no pass, no watch. Rows are counted with the client stopped.
    let before = offline(&mut h, table_rows);
    let (events, cold) = h.p.call("groups.owner.session", &at);
    assert_eq!(cold["error"], "pass_required", "{cold}");
    let asked = needs(&events);
    assert_eq!(asked.len(), 1, "{events:?}");
    assert_eq!(asked[0]["purpose"], "open");
    assert_eq!(asked[0]["groupId"], group);
    assert_eq!(asked[0]["spaceId"], hex::encode(SPACE));
    // Stopped again to count; the client after it is cold too.
    assert_eq!(offline(&mut h, table_rows), before, "nothing written");
    // The profile-level session needs no Group and no pass.
    let (events, bare) = h.p.call("groups.owner.session", &json!({}));
    assert!(bare["result"]["ownerId"].is_string(), "{bare}");
    assert!(needs(&events).is_empty(), "{events:?}");

    let open = open_pass(&h);
    assert_eq!(h.p.call("groups.pass.supply", &open).1["result"], json!({}));
    let (events, session) = h.p.call("groups.owner.session", &at);
    assert!(needs(&events).is_empty(), "one retry: {events:?}");
    assert_eq!(session["result"]["groupId"], group, "{session}");
    assert_eq!(session["result"]["actor"]["memberId"], me, "{session}");
    assert_ne!(session["result"]["epoch"], bare["result"]["epoch"]);

    // Expiry: a pass that lives 9s works now (and asks for its renewal),
    // and is no longer used once less than the 5s margin is left.
    let short = open_pass_for(&h, 9_000);
    assert_eq!(
        h.p.call("groups.pass.supply", &short).1["result"],
        json!({})
    );
    let (_, live) = h.p.call("groups.owner.session", &at);
    assert_eq!(live["result"]["groupId"], group, "{live}");
    tokio::time::sleep(std::time::Duration::from_millis(4_500)).await;
    let (events, expired) = h.p.call("groups.owner.session", &at);
    assert_eq!(expired["error"], "pass_required", "{expired}");
    let asked = needs(&events);
    assert_eq!(asked.len(), 1, "{events:?}");
    assert_eq!(asked[0]["purpose"], "open");
    let renewed = open_pass(&h);
    assert_eq!(
        h.p.call("groups.pass.supply", &renewed).1["result"],
        json!({})
    );
    let (events, again) = h.p.call("groups.owner.session", &at);
    assert!(needs(&events).is_empty(), "{events:?}");
    assert_eq!(
        again["result"]["epoch"], session["result"]["epoch"],
        "same device"
    );
    kill(h.p);
    let _ = h.stop.send(());
}

/// A member the owner removed: the node refuses the device. The session asks
/// for a pass twice (none held, then the first fresh one refused); from the
/// third call, within the refusal window, it and the policy reads answer
/// `cannot_check` with no `pass.needed`, never a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_owner_session_of_a_removed_member_is_cannot_check() {
    let mut h = hosted().await;
    let jo = join(&mut h, 0x21, "Jo");
    let at = json!({"groupId":jo.group});
    let Member {
        dir, id: jo_id, p, ..
    } = jo;
    let mut jp = p;
    let (_, mine) = jp.call("groups.owner.session", &at);
    assert_eq!(mine["result"]["actor"]["memberId"], jo_id, "{mine}");

    // The owner removes Jo, straight on the node. The owner's client holds
    // its profile exclusively: stop it, then read the device key.
    kill(h.p);
    let owner = owner_device(h.dir.path());
    let ca = fs::read(h.dir.path().join("hosted.der")).unwrap();
    let (bytes, _) = pass(&issuer(), &owner.public_key(), "open", 120_000);
    let mut c = managed_endpoint(h.port, &ca)
        .open_managed(&owner, SPACE, hex::decode(bytes).unwrap())
        .await
        .unwrap();
    c.command(
        [0x7d; 16],
        spaces_core::wire::Action::RemoveMember(hex_id(&jo_id)),
    )
    .await
    .unwrap();
    drop(c);

    // Jo's cold process (no watch to renew on its own).
    kill(jp);
    let mut jp = Pipe::start(dir.path());
    jp.call("hello", &json!({"version":2}));
    // 1: no pass yet; 2: the node refused the first fresh pass, so one more
    // is asked for; 3: it refused that one too, so the device is closed.
    for call in 1..=2 {
        let (events, reply) = jp.call("groups.owner.session", &at);
        assert_eq!(reply["error"], "pass_required", "call {call}: {reply}");
        let asked = needs(&events);
        assert_eq!(asked.len(), 1, "call {call}: {events:?}");
        assert_eq!(asked[0]["purpose"], "open");
        let device = PublicKey::from_sec1(
            &hex::decode(asked[0]["devicePublicKey"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let fresh = supplied(h.port, "open", 0x21, &device, json!({}));
        assert_eq!(jp.call("groups.pass.supply", &fresh).1["result"], json!({}));
    }
    // From the third call on, within the refusal window: closed, and no pass
    // is asked for again, for the session and the policy reads alike.
    for (call, op) in [
        (3, "groups.owner.session"),
        (4, "groups.owner.session"),
        (5, "groups.owner.current"),
    ] {
        let (events, reply) = jp.call(op, &at);
        assert_eq!(reply["error"], "cannot_check", "call {call} {op}: {reply}");
        assert!(needs(&events).is_empty(), "call {call} {op}: {events:?}");
    }
    kill(jp);
    let _ = h.stop.send(());
}

/// An owner narrows their personal bot's answer right to a role nobody
/// holds yet: the policy state still verifies, its rights version moves,
/// and nobody (not Jo, granted before) may ask the bot any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_rights_narrowed_to_an_empty_role_verify_and_let_nobody_ask() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let group = h.group.clone();
    let bot = personal_bot(&mut h);
    answer_to(
        &mut h,
        &bot,
        "grant-jo",
        json!([{"kind":"person","memberId":jo.id}]),
    );
    let granted = versions(&mut h.p, &group);
    assert!(ask_privately(&mut jo, &bot, "jo-1", "Before?").is_some());

    let at = json!({"groupId":group});
    let v0 = h.p.call("groups.roles.list", &at).1["result"]["version"].clone();
    let role = json!({"groupId":group,"opId":"role-empty","expectedVersion":v0,
        "name":"Nobody yet","memberIds":[]});
    let (_, saved) = h.p.call("groups.roles.save", &role);
    let role_id = saved["result"]["roles"]
        .as_array()
        .unwrap_or_else(|| panic!("{saved}"))
        .iter()
        .find(|r| r["name"] == "Nobody yet")
        .unwrap_or_else(|| panic!("{saved}"))["roleId"]
        .clone();
    answer_to(
        &mut h,
        &bot,
        "narrow-empty",
        json!([{"kind":"role","roleId":role_id}]),
    );
    let narrowed = versions(&mut h.p, &group);
    assert_ne!(narrowed.0, granted.0, "the rights version moves");
    // A personal bot's grants are sealed and enforced on the owner's
    // computer (no card, no accepted reply), not when a conversation
    // starts: the verified state is what decides who may ask. Its answer
    // right names only the empty role, which nobody holds, and Jo no
    // longer by person.
    let (_, state) = h.p.call("groups.owner.current", &at);
    let rights: Vec<&Value> = state["result"]["rights"]
        .as_array()
        .unwrap_or_else(|| panic!("{state}"))
        .iter()
        .filter(|r| r["bot"] == bot && r["ability"] == "answer")
        .collect();
    assert_eq!(rights.len(), 1, "{state}");
    assert_eq!(rights[0]["to"], json!([{"role":role_id}]), "{state}");
    let held = state["result"]["roles"]
        .as_array()
        .unwrap_or_else(|| panic!("{state}"))
        .iter()
        .any(|r| r["role"] == role_id);
    assert!(!held, "nobody holds the role: {state}");
    for m in [jo.p, h.p] {
        kill(m);
    }
    let _ = h.stop.send(());
}

/// The draft jobs announced among `events`.
fn draft_needed(events: &[Value]) -> Vec<&Value> {
    events
        .iter()
        .filter(|e| e["ev"] == "groups.approvals.draft.needed")
        .collect()
}

/// The hello-time draft announcement never connects to a hosted Group
/// without a live member pass, so it asks for nothing on its own: on a cold
/// process the first, unrelated request's reply carries exactly its own
/// events. The waiting job is announced once, by the first supply of a live,
/// matching member pass: not by a refused (forged) pass, which also gives no
/// access, nor by one too close to expiry, nor again by a second supply.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_hello_asks_for_nothing_and_a_live_member_pass_announces_the_waiting_draft_once() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let (group, channel) = (h.group.clone(), h.channel.clone());
    let bot = personal_bot(&mut h);
    // Jo may ask the bot and have its private answers: a card for Jo's
    // request waits for the bot's draft.
    let (version, roles) = rights_version(&mut h.p, &group, &bot);
    let save = json!({"groupId":group,"opId":"grant-private","expectedVersion":version,
        "botId":bot,"rolesVersion":roles,
        "abilities":[{"abilityId":"answer","version":1,
            "to":[{"kind":"person","memberId":jo.id}]}],
        "privateAnswers":[{"kind":"person","memberId":jo.id}]});
    let (_, saved) = h.p.call("groups.rights.save", &save);
    assert!(saved["result"].is_object(), "{saved}");
    ask_privately(&mut jo, &bot, "q-draft", "What did we decide?").expect("Jo may ask");

    // The owner's scan, with the bot's own pass: the job is drawn.
    let (events, _) = h.p.call(
        "groups.watch",
        &json!({"groupId":group,"channelIds":[channel]}),
    );
    let mut jobs: Vec<Value> = draft_needed(&events).into_iter().cloned().collect();
    if let Some(need) = bot_needs(&events).first().cloned().cloned() {
        let bot_key =
            PublicKey::from_sec1(&hex::decode(need["botPublicKey"].as_str().unwrap()).unwrap())
                .unwrap();
        let bot_pass = supplied(
            h.port,
            "bot",
            7,
            &bot_key,
            json!({"botKeyHash":need["botKeyHash"]}),
        );
        let (events, ok) = h.p.call("groups.pass.supply", &bot_pass);
        assert_eq!(ok["result"], json!({}), "{ok}");
        jobs.extend(draft_needed(&events).into_iter().cloned());
    }
    let job = jobs
        .first()
        .unwrap_or_else(|| panic!("no draft job drawn"))
        .clone();
    assert_eq!(job["groupId"], group, "{job}");
    assert!(jobs.iter().all(|j| j["jobId"] == job["jobId"]), "{jobs:?}");

    // A cold process: the hello announces nothing and asks for nothing, so
    // an unrelated request right after it gets exactly its own events.
    kill(std::mem::replace(&mut h.p, Pipe::start(h.dir.path())));
    h.p.call("hello", &json!({"version":2}));
    let (events, bare) = h.p.call("groups.owner.session", &json!({}));
    assert!(bare["result"]["ownerId"].is_string(), "{bare}");
    assert_eq!(events, Vec::<Value>::new(), "no hello-time events");

    // A refused (forged) pass: no announcement, and no access after it.
    let (forged_bytes, forged_expires) = pass(&key(0x22), &h.device, "open", 120_000);
    let mut forged = open_pass(&h);
    forged["pass"] = json!(forged_bytes);
    forged["expires"] = json!(forged_expires);
    let (events, refused) = h.p.call("groups.pass.supply", &forged);
    assert!(refused.get("result").is_none(), "{refused}");
    assert!(draft_needed(&events).is_empty(), "{events:?}");
    let at = json!({"groupId":group});
    let (events, denied) = h.p.call("groups.owner.session", &at);
    assert_eq!(denied["error"], "pass_required", "{denied}");
    assert_eq!(needs(&events).len(), 1, "{events:?}");
    assert!(draft_needed(&events).is_empty(), "{events:?}");

    // A pass too close to expiry is accepted but not live: still nothing.
    let short = open_pass_for(&h, 9_000);
    let (events, ok) = h.p.call("groups.pass.supply", &short);
    assert_eq!(ok["result"], json!({}), "{ok}");
    assert!(draft_needed(&events).is_empty(), "{events:?}");
    assert!(needs(&events).is_empty(), "{events:?}");

    // The first live matching pass announces the waiting job, once, and
    // asks for nothing.
    let live = open_pass(&h);
    let (events, ok) = h.p.call("groups.pass.supply", &live);
    assert_eq!(ok["result"], json!({}), "{ok}");
    assert_eq!(draft_needed(&events), vec![&job], "{events:?}");
    assert!(needs(&events).is_empty(), "{events:?}");
    let (events, ok) = h.p.call("groups.pass.supply", &open_pass(&h));
    assert_eq!(ok["result"], json!({}), "{ok}");
    assert!(draft_needed(&events).is_empty(), "once: {events:?}");
    kill(jo.p);
    kill(h.p);
    let _ = h.stop.send(());
}

/// Revoking one of the owner's devices (Plus's per-Space `revoke_endpoint`,
/// no `deny`) moves her private conversation to a new epoch. Her other
/// device's open watch is told, and it reseals and sends: the record for the
/// new epoch leaves out the revoked device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_a_device_reseals_private_conversations_for_the_other_devices() {
    let mut h = hosted().await;
    let jo = join(&mut h, 0x21, "Jo");
    let (group, channel) = (h.group.clone(), h.channel.clone());

    // The owner's second computer: same Mousse ID, its own endpoint.
    const EP_SECOND: [u8; 32] = [0xe7; 32];
    let second_dir = tempfile::tempdir().unwrap();
    write_profile(
        second_dir.path(),
        &fs::read(h.dir.path().join("hosted.der")).unwrap(),
        0x31,
    );
    let mut second = Pipe::start(second_dir.path());
    second.call("hello", &json!({"version":2}));
    let sync = json!({"spaces":[{"spaceId":hex::encode(SPACE),"state":"active","epoch":1,
        "owned":true,"name":"Team"}],"complete":true});
    let (_, synced) = second.call("groups.hosted.sync", &sync);
    assert!(synced["result"].is_object(), "{synced}");
    let (_, listed) = second.call("groups.list", &json!({}));
    let found = listed["result"]["groups"][0]["groupId"].clone();
    let (events, refused) = second.call("groups.info", &json!({"groupId":found}));
    assert_eq!(refused["error"], "pass_required", "{refused}");
    let device = PublicKey::from_sec1(
        &hex::decode(needs(&events)[0]["devicePublicKey"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let open = supplied_at(h.port, "open", 7, EP_SECOND, &device, json!({}));
    assert_eq!(
        second.call("groups.pass.supply", &open).1["result"],
        json!({})
    );
    let (_, info) = second.call("groups.info", &json!({"groupId":found}));
    let second_group = info["result"]["groupId"].as_str().unwrap().to_owned();
    watch(&mut second, &second_group, &channel);
    let (_, enrolled) = second.call("groups.private.channels", &json!({"groupId":second_group}));
    assert!(enrolled["result"].is_object(), "{enrolled}");

    // The owner starts a conversation with Jo, sealed to all their devices.
    let (_, preview) = h.p.call(
        "groups.private.preview",
        &json!({"groupId":group,"channelId":channel,"memberIds":[jo.id],"botIds":[]}),
    );
    let version = preview["result"]["version"].clone();
    let start = json!({"groupId":group,"channelId":channel,"memberIds":[jo.id],"botIds":[],
        "clientMessageId":"start-1","text":"Between us","mentions":[],"audienceVersion":version});
    let (_, started) = h.p.call("groups.private.start", &start);
    let conversation = started["result"]["conversationId"].clone();
    assert!(conversation.is_string(), "{started}");
    let path = h
        ._data
        .path()
        .join("managed")
        .join("spaces")
        .join(hex::encode(SPACE))
        .join("space.sqlite");
    let conv: Vec<u8> = hex::decode(conversation.as_str().unwrap()).unwrap();
    let epoch = || -> i64 {
        rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT epoch FROM private_conversations WHERE id=?",
                [&conv],
                |r| r.get(0),
            )
            .unwrap()
    };
    let before = epoch();
    // Let the start's own notices pass.
    std::thread::sleep(std::time::Duration::from_millis(500));
    h.p.call("groups.info", &json!({"groupId":group}));

    let body = mousse_net_core::cbor::encode(&mousse_net_core::cbor::Value::Map(vec![
        (
            1,
            mousse_net_core::cbor::Value::Text("revoke_endpoint".into()),
        ),
        (2, mousse_net_core::cbor::Value::Bytes(SPACE.to_vec())),
        (3, mousse_net_core::cbor::Value::Bytes(EP_SECOND.to_vec())),
    ]));
    let reply = mousse_spaces::admin_call(&admin_of(&h._data.path().join("managed")), &body)
        .await
        .unwrap();
    let mut f = mousse_net_core::cbor::Fields::decode(&reply).unwrap();
    assert_eq!(f.text(1).unwrap(), "revoked");
    assert_eq!(f.uint(4).unwrap(), 1);
    assert_eq!(epoch(), before + 1, "the revocation starts a new epoch");

    // The owner's surviving device is told on its open watch.
    let told = (0..40).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(250));
        let (events, _) = h.p.call("groups.info", &json!({"groupId":group}));
        events
            .iter()
            .any(|e| e["what"] == "private" && e["conversationId"] == conversation)
    });
    assert!(told, "the surviving device was not told of the new epoch");

    // It reseals for the new epoch and sends.
    let send = json!({"groupId":group,"conversationId":conversation,
        "clientMessageId":"after-1","text":"After the revoke","mentions":[],
        "audienceVersion":version});
    let (_, sent) = h.p.call("groups.private.send", &send);
    assert_eq!(sent["result"]["receipt"]["sequence"], "2", "{sent}");
    let resealed: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM private_keys WHERE conversation=? AND epoch=?",
            rusqlite::params![&conv, epoch()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(resealed, 1, "a record for the new epoch is stored");
    // The store accepts a record only when it is sealed to exactly the
    // current devices, and the revoked one has none left.
    let kept: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM private_seal_keys WHERE device IN
             (SELECT id FROM devices WHERE endpoint_ref=?)",
            [EP_SECOND],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, 0);

    kill(second);
    kill(jo.p);
    let _ = h.stop.send(());
}
