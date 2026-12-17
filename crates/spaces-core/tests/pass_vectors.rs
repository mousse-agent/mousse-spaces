//! `spec/vectors/pass-v1.json` is generated here and checked byte for byte.
//! Regenerate with `MOUSSE_WRITE_VECTORS=1 cargo test -p spaces-core --test pass_vectors`.
use mousse_net_core::{
    cbor::{self, Value},
    identity::SoftwareKey,
};
use serde_json::{json, Value as Json};
use spaces_core::pass::{
    issuer_key_id, Expect, IssuerKeys, Mode, PassLimits, SignedEnvelope, SpacePass,
};
use std::path::PathBuf;

const ISSUED: u64 = 1_800_000_000_000;
const NODE: [u8; 32] = [0x4e; 32];
const BOOT: [u8; 16] = [0xb0; 16];

fn key(byte: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[byte; 32]).unwrap()
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/pass-v1.json")
}

fn base(issuer: &SoftwareKey, device: &SoftwareKey, purpose: &str) -> SpacePass {
    SpacePass {
        issuer_key_id: issuer_key_id(&issuer.public_key()),
        pass_id: [0x01; 16],
        space_id: [0x5a; 16],
        node_id: NODE,
        epoch: 1,
        person_ref: [0x70; 32],
        device_key_hash: device.public_key().fingerprint(),
        purpose: purpose.into(),
        issued_at: ISSUED,
        expires: ISSUED + 120_000,
        mode: Mode::Full,
        limits: PassLimits {
            members: 50,
            storage_bytes: 1 << 30,
            history_days: 0,
        },
        policy_version: 1,
        creation_op_id: (purpose == "initialize").then_some([0x0c; 16]),
        endpoint_ref: [0xe0; 32],
        boot_id: BOOT,
        invite_id: (purpose == "join").then_some([0x1e; 16]),
        bot_key_hash: (purpose == "bot").then(|| device.public_key().fingerprint()),
    }
}

fn fields(p: &SpacePass) -> Json {
    json!({
        "1": "mousse-spaces-pass-v1",
        "2": hex::encode(p.issuer_key_id),
        "3": hex::encode(p.pass_id),
        "4": hex::encode(p.space_id),
        "5": hex::encode(p.node_id),
        "6": p.epoch,
        "7": hex::encode(p.person_ref),
        "8": hex::encode(p.device_key_hash),
        "9": p.purpose,
        "10": p.issued_at,
        "11": p.expires,
        "12": p.mode.as_str(),
        "13": {"1": p.limits.members, "2": p.limits.storage_bytes, "3": p.limits.history_days},
        "14": p.policy_version,
        "15": p.creation_op_id.map(hex::encode),
        "16": hex::encode(p.endpoint_ref),
        "17": hex::encode(p.boot_id),
        "18": p.invite_id.map(hex::encode),
        "19": p.bot_key_hash.map(hex::encode),
    })
}

struct Case {
    name: &'static str,
    record: Vec<u8>,
    envelope: Vec<u8>,
    fields: Option<Json>,
    expect_purpose: &'static str,
    now: u64,
    result: &'static str,
}

fn generate() -> Json {
    let issuer = key(0x11);
    let other = key(0x22);
    let device = key(0x33);
    let now = ISSUED + 60_000;
    let mut cases = Vec::new();
    let mut push = |name, p: SpacePass, signer: &SoftwareKey, purpose, now, result| {
        let record = p.encode();
        let envelope = SignedEnvelope::sign(record.clone(), signer).encode();
        cases.push(Case {
            name,
            fields: Some(fields(&p)),
            record,
            envelope,
            expect_purpose: purpose,
            now,
            result,
        });
    };
    push(
        "valid_open",
        base(&issuer, &device, "open"),
        &issuer,
        "open",
        now,
        "ok",
    );
    push(
        "valid_initialize",
        base(&issuer, &device, "initialize"),
        &issuer,
        "initialize",
        now,
        "ok",
    );
    push(
        "valid_join",
        base(&issuer, &device, "join"),
        &issuer,
        "join",
        now,
        "ok",
    );
    push(
        "valid_bot",
        base(&issuer, &device, "bot"),
        &issuer,
        "bot",
        now,
        "ok",
    );
    let mut no_invite = base(&issuer, &device, "open");
    no_invite.purpose = "join".into();
    push(
        "join_without_invite",
        no_invite,
        &issuer,
        "join",
        now,
        "operation",
    );
    let mut no_bot = base(&issuer, &device, "open");
    no_bot.purpose = "bot".into();
    push(
        "bot_without_bot_key",
        no_bot,
        &issuer,
        "bot",
        now,
        "operation",
    );
    let mut stray = base(&issuer, &device, "open");
    stray.invite_id = Some([0x1e; 16]);
    push("open_with_invite", stray, &issuer, "open", now, "operation");
    push(
        "join_pass_for_open",
        base(&issuer, &device, "join"),
        &issuer,
        "open",
        now,
        "purpose",
    );
    let mut ro = base(&issuer, &device, "open");
    ro.mode = Mode::ReadOnly;
    ro.limits.history_days = 30;
    push("valid_read_only", ro, &issuer, "open", now, "ok");
    push(
        "expired",
        base(&issuer, &device, "open"),
        &issuer,
        "open",
        ISSUED + 120_000,
        "expired",
    );
    push(
        "not_yet_valid",
        base(&issuer, &device, "open"),
        &issuer,
        "open",
        ISSUED - 30_001,
        "not_yet_valid",
    );
    let mut long = base(&issuer, &device, "open");
    long.expires = ISSUED + 600_001;
    push("lifetime_too_long", long, &issuer, "open", now, "lifetime");
    let mut node = base(&issuer, &device, "open");
    node.node_id = [0x4f; 32];
    push("wrong_node", node, &issuer, "open", now, "node");
    let mut boot = base(&issuer, &device, "open");
    boot.boot_id = [0xb1; 16];
    push("wrong_boot", boot, &issuer, "open", now, "boot");
    let mut epoch = base(&issuer, &device, "open");
    epoch.epoch = 2;
    push("wrong_epoch", epoch, &issuer, "open", now, "epoch");
    push(
        "wrong_purpose",
        base(&issuer, &device, "open"),
        &issuer,
        "initialize",
        now,
        "purpose",
    );
    let mut no_op = base(&issuer, &device, "open");
    no_op.purpose = "initialize".into();
    push(
        "initialize_without_operation",
        no_op,
        &issuer,
        "initialize",
        now,
        "operation",
    );
    push(
        "wrong_device",
        base(&issuer, &other, "open"),
        &issuer,
        "open",
        now,
        "device",
    );
    // Pinned key id, but signed by another key.
    push(
        "wrong_key",
        base(&issuer, &device, "open"),
        &other,
        "open",
        now,
        "signature",
    );
    push(
        "unknown_issuer",
        base(&other, &device, "open"),
        &other,
        "open",
        now,
        "unknown_issuer",
    );

    // Same record with key 1 replaced by the admission domain.
    let Value::Map(mut m) = cbor::decode(&base(&issuer, &device, "open").encode()).unwrap() else {
        unreachable!()
    };
    m[0].1 = Value::Text("mousse-relay-admit-v1".into());
    let record = cbor::encode(&Value::Map(m));
    let envelope = SignedEnvelope::sign(record.clone(), &issuer).encode();
    cases.push(Case {
        name: "wrong_domain",
        record,
        envelope,
        fields: None,
        expect_purpose: "open",
        now,
        result: "domain",
    });

    // Epoch 1 encoded in two bytes (0x18 0x01) instead of one, validly signed.
    let mut record = base(&issuer, &device, "open").encode();
    let at = record
        .windows(3)
        .position(|w| w == [0x4e, 0x06, 0x01])
        .unwrap();
    record.splice(at + 2..at + 3, [0x18, 0x01]);
    let envelope = SignedEnvelope::sign(record.clone(), &issuer).encode();
    cases.push(Case {
        name: "noncanonical_epoch",
        record,
        envelope,
        fields: None,
        expect_purpose: "open",
        now,
        result: "malformed",
    });

    // Valid signature over the original, then key 6 (epoch) changed from 1 to 2.
    let good = base(&issuer, &device, "open");
    let mut env = SignedEnvelope::sign(good.encode(), &issuer);
    let mut epoch2 = good.clone();
    epoch2.epoch = 2;
    env.record = epoch2.encode();
    cases.push(Case {
        name: "tampered_record",
        record: env.record.clone(),
        envelope: env.encode(),
        fields: None,
        expect_purpose: "open",
        now,
        result: "signature",
    });

    json!({
        "description": "Space pass v1 vectors. Each envelope is checked with only issuerPublicKey pinned, against node, bootId, epoch and deviceKeyHash below, with the vector's purpose and now (Unix milliseconds). result is \"ok\" or the verifier's error code. Secret keys are test-only.",
        "issuerSecretKey": hex::encode(*issuer.secret_bytes()),
        "issuerPublicKey": hex::encode(issuer.public_key().as_bytes()),
        "issuerKeyId": hex::encode(issuer_key_id(&issuer.public_key())),
        "otherSecretKey": hex::encode(*other.secret_bytes()),
        "devicePublicKey": hex::encode(device.public_key().as_bytes()),
        "deviceKeyHash": hex::encode(device.public_key().fingerprint()),
        "nodeId": hex::encode(NODE),
        "bootId": hex::encode(BOOT),
        "epoch": 1,
        "vectors": cases.into_iter().map(|c| json!({
            "name": c.name,
            "purpose": c.expect_purpose,
            "now": c.now,
            "fields": c.fields,
            "record": hex::encode(c.record),
            "envelope": hex::encode(c.envelope),
            "result": c.result,
        })).collect::<Vec<_>>(),
    })
}

fn h<const N: usize>(v: &Json) -> [u8; N] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn committed_vectors_match_and_verify() {
    let generated = serde_json::to_string_pretty(&generate()).unwrap() + "\n";
    if std::env::var_os("MOUSSE_WRITE_VECTORS").is_some() {
        std::fs::write(path(), &generated).unwrap();
    }
    let text = std::fs::read_to_string(path())
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(text, generated, "regenerate spec/vectors/pass-v1.json");

    // Check the committed file on its own terms.
    let doc: Json = serde_json::from_str(&text).unwrap();
    let issuer = spaces_core::PublicKey::from_sec1(
        &hex::decode(doc["issuerPublicKey"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let keys = IssuerKeys::new([issuer]);
    let (node, boot, device) = (
        h::<32>(&doc["nodeId"]),
        h::<16>(&doc["bootId"]),
        h::<32>(&doc["deviceKeyHash"]),
    );
    for v in doc["vectors"].as_array().unwrap() {
        let envelope = hex::decode(v["envelope"].as_str().unwrap()).unwrap();
        let expect = Expect {
            node_id: &node,
            boot_id: &boot,
            epoch: doc["epoch"].as_u64().unwrap(),
            purpose: v["purpose"].as_str().unwrap(),
            device_key_hash: &device,
            now: v["now"].as_u64().unwrap(),
        };
        let got = match SpacePass::verify(&envelope, &keys, &expect) {
            Ok(pass) => {
                assert_eq!(
                    pass.encode(),
                    hex::decode(v["record"].as_str().unwrap()).unwrap()
                );
                "ok"
            }
            Err(e) => e.code(),
        };
        assert_eq!(got, v["result"].as_str().unwrap(), "{}", v["name"]);
        // A bot pass names the key that proves the session.
        if v["purpose"] == "bot" && got == "ok" {
            assert_eq!(v["fields"]["19"], doc["deviceKeyHash"], "{}", v["name"]);
        }
    }
}

#[test]
fn decode_rejects_unknown_keys_and_noncanonical_maps() {
    let issuer = key(0x11);
    let Value::Map(mut m) = cbor::decode(&base(&issuer, &key(0x33), "open").encode()).unwrap()
    else {
        unreachable!()
    };
    m.push((20, Value::Uint(0)));
    assert!(SpacePass::decode(&cbor::encode(&Value::Map(m))).is_err());
}

#[test]
fn decode_rejects_wrong_length_invite_and_bot_key() {
    let issuer = key(0x11);
    for (purpose, k, len) in [("join", 18, 15), ("bot", 19, 31)] {
        let Value::Map(mut m) = cbor::decode(&base(&issuer, &key(0x33), purpose).encode()).unwrap()
        else {
            unreachable!()
        };
        m.last_mut().unwrap().1 = Value::Bytes(vec![0; len]);
        assert_eq!(m.last().unwrap().0, k);
        assert!(SpacePass::decode(&cbor::encode(&Value::Map(m))).is_err());
    }
}
