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
}

/// One person in the Group, on a profile of their own.
struct Member {
    dir: TempDir,
    group: String,
    channel: String,
    id: Value,
    p: Pipe,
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
    let mut claim = claims(&issuer(), &key(1).public_key(), 1, device, purpose, 120_000);
    claim.person_ref = [person; 32];
    // The owner's passes name the endpoint the other hosted tests use.
    claim.endpoint_ref = if person == 7 {
        [0xe0; 32]
    } else {
        [person; 32]
    };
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
    let data = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    protect(data.path(), 0o700);
    let (port, root, stop) = node(&data.path().join("managed")).await;
    let dir = tempfile::tempdir().unwrap();
    write_profile(dir.path(), &root, 9);
    let mut p = Pipe::start(dir.path());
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
    };
    let open = open_pass(&h);
    assert_eq!(h.p.call("groups.pass.supply", &open).1["result"], json!({}));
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

/// The rights version of `bot`, as the owner reads it now.
fn rights_version(p: &mut Pipe, group: &str, bot: &Value) -> Value {
    let (_, rights) = p.call("groups.rights.read", &json!({"groupId":group,"botId":bot}));
    assert_eq!(rights["result"]["personal"], true, "{rights}");
    rights["result"]["version"].clone()
}

fn answer_to(h: &mut Hosted, bot: &Value, op: &str, to: Value) -> Value {
    let version = rights_version(&mut h.p, &h.group, bot);
    let save = json!({"groupId":h.group,"opId":op,"expectedVersion":version,"botId":bot,
        "abilities":[{"abilityId":"answer","version":1,"to":to}]});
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
/// off, and after an owner change the earlier term decides nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_agreements_and_receipts_are_the_owners_and_end_with_an_owner_change() {
    let mut h = hosted().await;
    let mut jo = join(&mut h, 0x21, "Jo");
    let sam = join(&mut h, 0x22, "Sam");
    let group = h.group.clone();
    let bot = personal_bot(&mut h);
    let at = json!({"groupId":group});
    let v0 = h.p.call("groups.roles.list", &at).1["result"]["version"].clone();
    let role = json!({"groupId":group,"opId":"role-1","expectedVersion":v0,"name":"Design",
        "memberIds":[jo.id,sam.id]});
    let (_, saved) = h.p.call("groups.roles.save", &role);
    let role_id = saved["result"]["roles"][0]["roleId"].clone();
    assert!(role_id.is_string(), "{saved}");
    answer_to(
        &mut h,
        &bot,
        "grant-design",
        json!([{"kind":"role","roleId":role_id}]),
    );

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

    // The owner hands the Group to Jo. Sam's agreement, waiting from the
    // earlier term, decides nothing now and agree is no longer offered.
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
    let now_version = agreed["result"]["version"].clone();
    let (_, late) = h.p.call(
        "groups.rights.agree",
        &decide(&group, "late", &for_sam, true, &now_version),
    );
    assert!(late.get("result").is_none(), "{late}");
    assert!(
        ["cannot_check", "stale_revision", "owner_changed"]
            .contains(&late["error"].as_str().unwrap()),
        "{late}"
    );
    let offered = methods(&mut h.p, &group);
    assert!(!has(&offered, "groups.rights.agree"), "{offered:?}");
    for m in [jo.p, sam.p, h.p] {
        kill(m);
    }
    let _ = h.stop.send(());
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
            "text":"Here it is","replyTo":to})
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

    // The owner narrows the bot's rights: a new receipt or publication at
    // the earlier versions is refused; what was stored stays.
    let at = json!({"groupId":group});
    let v0 = h.p.call("groups.roles.list", &at).1["result"]["version"].clone();
    let role = json!({"groupId":group,"opId":"role-1","expectedVersion":v0,"name":"Design",
        "memberIds":[jo.id]});
    let (_, saved) = h.p.call("groups.roles.save", &role);
    let role_id = saved["result"]["roles"][0]["roleId"].clone();
    assert!(role_id.is_string(), "{saved}");
    answer_to(
        &mut h,
        &bot,
        "narrow",
        json!([{"kind":"role","roleId":role_id}]),
    );
    let b = ask(&mut h, &bot, "ask-2", Some(&a.conversation));
    let (_, refused) = h.p.call(
        "groups.owner.receipts.record",
        &record_of(&group, "receipt-2", &b, &bot, &v),
    );
    assert_eq!(refused["error"], "cannot_check", "{refused}");
    let (late, _) = commit_of(&group, &b, &bot, &v);
    assert_eq!(
        h.p.call("groups.owner.publication.commit", &late).1["result"],
        "stale"
    );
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
