//! Managed Groups membership belongs to the Mousse ID. Once one computer
//! joins, every other device signed in to the same Mousse ID (the pass's
//! `person_ref`) is that same member on its first `open`, with no setting,
//! join request or approval. Revocation, account switches and removal still
//! cut access.
use mousse_net_core::cbor::{self, Fields, Value};
use mousse_spaces::{Assignment, Assignments, Managed, Server};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use spaces_client::{now, pin, Endpoint, Error};
use spaces_core::{
    pass::{issuer_key_id, IssuerKeys, Mode, PassLimits, SignedEnvelope, SpacePass},
    wire::Action,
    Id, Selection,
};
use spaces_store::{GroupLimits, ManagedStore, SoftwareKey, StageRequest};
use std::{path::Path, time::Duration};
use tokio::sync::oneshot;

const SPACE: Id = [0x5d; 16];
const OP: Id = [0x0c; 16];
const BOOT: Id = [0xb0; 16];
const LIMITS: GroupLimits = GroupLimits {
    version: 2,
    max_people: 10,
    max_bytes: 1 << 20,
    read_only: false,
};
/// The owner's Mousse ID and the Mousse ID that computers A, B and C share.
const OWNER_ID: [u8; 32] = [0x70; 32];
const ADA_ID: [u8; 32] = [0xa0; 32];
const EP_A: [u8; 32] = [0xea; 32];
const EP_B: [u8; 32] = [0xeb; 32];
const EP_C: [u8; 32] = [0xec; 32];

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn node_id() -> [u8; 32] {
    key(1).public_key().fingerprint()
}

/// What Plus signs for `device`, signed in to the Mousse ID `person`.
fn pass(
    device: &SoftwareKey,
    purpose: &str,
    person: [u8; 32],
    endpoint: [u8; 32],
    invite: Option<Id>,
) -> Vec<u8> {
    let issuer = key(0x11);
    let issued = now().unwrap();
    SignedEnvelope::sign(
        SpacePass {
            issuer_key_id: issuer_key_id(&issuer.public_key()),
            pass_id: spaces_client::random().unwrap(),
            space_id: SPACE,
            node_id: node_id(),
            epoch: 1,
            person_ref: person,
            device_key_hash: device.public_key().fingerprint(),
            purpose: purpose.into(),
            issued_at: issued,
            expires: issued + 120_000,
            mode: Mode::Full,
            limits: PassLimits {
                members: LIMITS.max_people,
                storage_bytes: LIMITS.max_bytes,
                history_days: 0,
            },
            policy_version: LIMITS.version,
            creation_op_id: (purpose == "initialize").then_some(OP),
            endpoint_ref: endpoint,
            boot_id: BOOT,
            invite_id: invite,
            bot_key_hash: None,
        }
        .encode(),
        &issuer,
    )
    .encode()
}

struct Node {
    e: Endpoint,
    admin: std::path::PathBuf,
    stop: oneshot::Sender<()>,
}

/// A managed node started exactly as `main` starts it: no device setting.
async fn start(root: &Path) -> Node {
    std::fs::create_dir_all(root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    ManagedStore::open(root)
        .unwrap()
        .stage(StageRequest {
            space_id: SPACE,
            epoch: 1,
            job_id: [3; 16],
            limits: LIMITS,
        })
        .unwrap();
    let assignments = Assignments::default();
    assignments.set(
        SPACE,
        Assignment {
            epoch: 1,
            lease_until: now().unwrap() + 600_000,
            limits: LIMITS,
            history_days: 0,
        },
    );
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let authority = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&authority).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let cert = leaf
        .signed_by(&leaf_key, &Issuer::new(ca, authority))
        .unwrap();
    let server = Server::bind_managed(
        "127.0.0.1:0".parse().unwrap(),
        Managed {
            store: ManagedStore::open(root).unwrap(),
            issuers: IssuerKeys::new([key(0x11).public_key()]).into(),
            denials: Default::default(),
            assignments,
            node_id: node_id(),
            boot_id: BOOT,
        },
        cert.der().to_vec(),
        leaf_key.serialize_der(),
        key(1),
    )
    .await
    .unwrap();
    let e = Endpoint::pinned(
        server.address().unwrap(),
        ca_cert.der().to_vec(),
        pin(cert.der()).unwrap(),
        key(1).public_key(),
    );
    let admin = if cfg!(windows) {
        let n: [u8; 8] = spaces_client::random().unwrap();
        format!(r"\\.\pipe\mousse-spaces-same-id-{}", hex::encode(n)).into()
    } else {
        root.parent().unwrap().join("admin.sock")
    };
    let listener = server.admin().await.unwrap().bind(&admin).unwrap();
    tokio::spawn(listener.run(std::future::pending()));
    let (stop, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Node { e, admin, stop }
}

/// `revoke_endpoint` for this Space; returns how many devices it revoked.
async fn revoke_endpoint(path: &Path, endpoint: [u8; 32]) -> u64 {
    let body = cbor::encode(&Value::Map(vec![
        (1, Value::Text("revoke_endpoint".into())),
        (2, Value::Bytes(SPACE.to_vec())),
        (3, Value::Bytes(endpoint.to_vec())),
    ]));
    let reply = mousse_spaces::admin_call(path, &body).await.unwrap();
    let mut f = Fields::decode(&reply).unwrap();
    assert_eq!(f.text(1).unwrap(), "revoked");
    f.uint(4).unwrap()
}

/// `deny` the endpoint for ten minutes, as Plus does on unlink.
async fn deny(path: &Path, endpoint: [u8; 32]) {
    let body = cbor::encode(&Value::Map(vec![
        (1, Value::Text("deny".into())),
        (2, Value::Bytes(endpoint.to_vec())),
        (3, Value::Uint(now().unwrap() + 600_000)),
    ]));
    let reply = mousse_spaces::admin_call(path, &body).await.unwrap();
    assert_eq!(Fields::decode(&reply).unwrap().text(1).unwrap(), "denied");
}

/// The Group as the tests need it: the owner, Ada (joined from computer A by
/// invite and approved), Ada made an admin, and a channel only Ada and the
/// owner can read.
struct Group {
    node: Node,
    ada: Id,
    private: Id,
}

async fn group(root: &Path) -> Group {
    let node = start(root).await;
    let (owner, a) = (key(0x33), key(0x44));
    node.e
        .initialize(
            &owner,
            SPACE,
            pass(&owner, "initialize", OWNER_ID, [0xe0; 32], None),
            OP,
            "Team",
            "Owner",
        )
        .await
        .unwrap();
    let mut o = node
        .e
        .open_managed(
            &owner,
            SPACE,
            pass(&owner, "open", OWNER_ID, [0xe0; 32], None),
        )
        .await
        .unwrap();
    let invite = o
        .command([4; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap()
        .unwrap();
    node.e
        .join_managed(
            &a,
            SPACE,
            invite,
            "Ada",
            pass(&a, "join", ADA_ID, EP_A, Some(invite)),
        )
        .await
        .unwrap();
    let pending = o.pending(None).await.unwrap().pop().unwrap();
    o.command(
        [5; 16],
        Action::Decide {
            pending,
            approve: true,
        },
    )
    .await
    .unwrap();
    let mut ca = node
        .e
        .open_managed(&a, SPACE, pass(&a, "open", ADA_ID, EP_A, None))
        .await
        .unwrap();
    let ada = ca.member();
    o.command(
        [6; 16],
        Action::SetAdmin {
            member: ada,
            admin: true,
        },
    )
    .await
    .unwrap();
    let me = o.member();
    let private = o
        .command(
            [7; 16],
            Action::CreateChannel(Selection {
                name: "ada-only".into(),
                members: vec![me, ada],
                bots: vec![],
            }),
        )
        .await
        .unwrap()
        .unwrap();
    let draft = ca.prepare(private, "from A").unwrap();
    ca.transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    Group { node, ada, private }
}

/// Computer B (a new device key of Ada's Mousse ID) opens the Group and is
/// Ada: same member, role and channel access, with no join request, approval,
/// member revision bump or extra member. It reads A's history and posts as
/// Ada. Computer C, offline until now, binds the same way on its first open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_device_of_the_mousse_id_is_the_same_member() {
    let dir = tempfile::tempdir().unwrap();
    let g = group(&dir.path().join("managed")).await;
    let (owner, a, b, c) = (key(0x33), key(0x44), key(0x45), key(0x46));
    let mut o = g
        .node
        .e
        .open_managed(
            &owner,
            SPACE,
            pass(&owner, "open", OWNER_ID, [0xe0; 32], None),
        )
        .await
        .unwrap();
    let before = o.group_directory().await.unwrap();

    let mut cb = g
        .node
        .e
        .open_managed(&b, SPACE, pass(&b, "open", ADA_ID, EP_B, None))
        .await
        .expect("B is Ada's device and opens with no join");
    assert_eq!(cb.member(), g.ada);
    let seen = cb.group_directory().await.unwrap();
    assert_eq!(seen.my_member_id, g.ada);
    assert_eq!(seen.role, "admin");
    assert!(seen.channels.iter().any(|ch| ch.id == g.private));
    assert!(o.pending(None).await.unwrap().is_empty(), "no join request");
    let after = o.group_directory().await.unwrap();
    assert_eq!(after.settings.revision, before.settings.revision);
    assert_eq!(after.members.len(), before.members.len(), "no new member");

    // B reads A's history and posts as Ada; A sees it as Ada's.
    let rows = cb.history(g.private, None).await.unwrap().rows;
    let from_a = rows.iter().find(|r| r.message.text == "from A").unwrap();
    assert_eq!(from_a.message.member, g.ada);
    assert_eq!(from_a.message.author, a.public_key());
    let draft = cb.prepare(g.private, "from B").unwrap();
    cb.transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut ca = g
        .node
        .e
        .open_managed(&a, SPACE, pass(&a, "open", ADA_ID, EP_A, None))
        .await
        .unwrap();
    let rows = ca.history(g.private, None).await.unwrap().rows;
    let from_b = rows.iter().find(|r| r.message.text == "from B").unwrap();
    assert_eq!(from_b.message.member, g.ada);
    assert_eq!(from_b.message.author, b.public_key());

    // C was offline the whole time and binds on its first open.
    let mut cc = g
        .node
        .e
        .open_managed(&c, SPACE, pass(&c, "open", ADA_ID, EP_C, None))
        .await
        .unwrap();
    assert_eq!(cc.member(), g.ada);
    let rows = cc.history(g.private, None).await.unwrap().rows;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        o.group_directory().await.unwrap().members.len(),
        before.members.len()
    );
    let _ = g.node.stop.send(());
}

/// Signing B out (Plus's per-Space `revoke_endpoint`, with `deny` when
/// asked) closes B's live stream and refuses its next request. B cannot bind
/// again on that endpoint with any key. Only B loses access: Ada stays a
/// member, A keeps posting, and another device of hers still binds.
async fn sign_out_cuts_off_only_that_device(with_deny: bool) {
    let dir = tempfile::tempdir().unwrap();
    let g = group(&dir.path().join("managed")).await;
    let (a, b) = (key(0x44), key(0x45));
    let (mut sub, _) = g
        .node
        .e
        .open_managed(&b, SPACE, pass(&b, "open", ADA_ID, EP_B, None))
        .await
        .unwrap()
        .subscribe(&[(g.private, 0)])
        .await
        .unwrap();
    let mut cb = g
        .node
        .e
        .open_managed(&b, SPACE, pass(&b, "open", ADA_ID, EP_B, None))
        .await
        .unwrap();

    assert_eq!(revoke_endpoint(&g.node.admin, EP_B).await, 1);
    if with_deny {
        deny(&g.node.admin, EP_B).await;
    }

    let end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Err(e) = sub.next().await {
                return e;
            }
        }
    })
    .await
    .expect("B's live stream stayed open");
    assert!(matches!(end, Error::Denied), "{end:?}");
    assert!(cb.history(g.private, None).await.is_err());
    assert!(g
        .node
        .e
        .open_managed(&b, SPACE, pass(&b, "open", ADA_ID, EP_B, None))
        .await
        .is_err());
    let reinstall = key(0x48);
    assert!(g
        .node
        .e
        .open_managed(
            &reinstall,
            SPACE,
            pass(&reinstall, "open", ADA_ID, EP_B, None)
        )
        .await
        .is_err());

    let mut ca = g
        .node
        .e
        .open_managed(&a, SPACE, pass(&a, "open", ADA_ID, EP_A, None))
        .await
        .unwrap();
    let draft = ca.prepare(g.private, "A still works").unwrap();
    ca.transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let c = key(0x46);
    let cc = g
        .node
        .e
        .open_managed(&c, SPACE, pass(&c, "open", ADA_ID, EP_C, None))
        .await
        .expect("Ada is still a member after one device signs out");
    assert_eq!(cc.member(), g.ada);
    let _ = g.node.stop.send(());
}

/// Plus's sign-out or unlink of one computer: `deny` and `revoke_endpoint`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_out_one_device_with_deny_cuts_off_only_that_device() {
    sign_out_cuts_off_only_that_device(true).await;
}

/// The same with `revoke_endpoint` alone, as when Plus's `deny` is lost or
/// has expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_out_one_device_without_deny_cuts_off_only_that_device() {
    sign_out_cuts_off_only_that_device(false).await;
}

/// A device signed in to another Mousse ID is not bound to Ada and gets no
/// access to her channels, even on an endpoint no one has used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_of_another_mousse_id_is_not_bound() {
    let dir = tempfile::tempdir().unwrap();
    let g = group(&dir.path().join("managed")).await;
    let other = key(0x47);
    assert!(matches!(
        g.node
            .e
            .open_managed(
                &other,
                SPACE,
                pass(&other, "open", [0x99; 32], [0xef; 32], None)
            )
            .await,
        Err(Error::Denied)
    ));
    // Still refused after a first try: nothing was bound.
    assert!(g
        .node
        .e
        .open_managed(
            &other,
            SPACE,
            pass(&other, "open", [0x99; 32], [0xef; 32], None)
        )
        .await
        .is_err());
    let _ = g.node.stop.send(());
}

/// Leaving or being removed from the Group (the app's `RemoveMember`; Plus
/// never sends it) removes every device of the Mousse ID: A, B and a device
/// that never opened before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_the_member_removes_every_device() {
    let dir = tempfile::tempdir().unwrap();
    let g = group(&dir.path().join("managed")).await;
    let (owner, a, b, c) = (key(0x33), key(0x44), key(0x45), key(0x46));
    let mut cb = g
        .node
        .e
        .open_managed(&b, SPACE, pass(&b, "open", ADA_ID, EP_B, None))
        .await
        .unwrap();
    let mut o = g
        .node
        .e
        .open_managed(
            &owner,
            SPACE,
            pass(&owner, "open", OWNER_ID, [0xe0; 32], None),
        )
        .await
        .unwrap();
    o.command([8; 16], Action::RemoveMember(g.ada))
        .await
        .unwrap();

    assert!(cb.history(g.private, None).await.is_err());
    for (k, ep) in [(&a, EP_A), (&b, EP_B), (&c, EP_C)] {
        assert!(
            g.node
                .e
                .open_managed(k, SPACE, pass(k, "open", ADA_ID, ep, None))
                .await
                .is_err(),
            "a device of the removed member still opens"
        );
    }
    let _ = g.node.stop.send(());
}

/// Two new devices of Ada's Mousse ID open for the first time at once. Both
/// bind to Ada as distinct devices; the member count and the Group revision
/// stay as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_new_devices_opening_at_once_both_bind_to_the_same_member() {
    let dir = tempfile::tempdir().unwrap();
    let g = group(&dir.path().join("managed")).await;
    let (owner, b, c) = (key(0x33), key(0x45), key(0x46));
    let mut o = g
        .node
        .e
        .open_managed(
            &owner,
            SPACE,
            pass(&owner, "open", OWNER_ID, [0xe0; 32], None),
        )
        .await
        .unwrap();
    let before = o.group_directory().await.unwrap();

    let (eb, ec) = (g.node.e.clone(), g.node.e.clone());
    let (pb, pc) = (
        pass(&b, "open", ADA_ID, EP_B, None),
        pass(&c, "open", ADA_ID, EP_C, None),
    );
    let (cb, cc) = tokio::join!(
        eb.open_managed(&b, SPACE, pb),
        ec.open_managed(&c, SPACE, pc)
    );
    let (mut cb, mut cc) = (cb.expect("B binds"), cc.expect("C binds"));
    assert_eq!(cb.member(), g.ada);
    assert_eq!(cc.member(), g.ada);
    assert_ne!(cb.device_id(), cc.device_id());
    assert_eq!(cb.group_directory().await.unwrap().my_member_id, g.ada);
    assert_eq!(cc.group_directory().await.unwrap().my_member_id, g.ada);

    let after = o.group_directory().await.unwrap();
    assert_eq!(after.settings.revision, before.settings.revision);
    assert_eq!(after.members.len(), before.members.len(), "no new member");
    assert!(o.pending(None).await.unwrap().is_empty(), "no join request");
    let _ = g.node.stop.send(());
}
