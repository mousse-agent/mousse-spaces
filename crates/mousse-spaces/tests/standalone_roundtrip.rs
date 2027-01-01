use mousse_spaces::Server;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use spaces_client::{now, pin, Draft, Endpoint, Error, PendingState, Trust};
use spaces_core::{
    wire::{
        messages::{List, ROOM},
        Action, Owner,
    },
    Command, Id,
};
use spaces_store::{Service, SoftwareKey};
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio::{sync::oneshot, task::JoinHandle, time::timeout};

#[path = "standalone_roundtrip/bots.rs"]
mod bots;
#[path = "standalone_roundtrip/channel_prefs.rs"]
mod channel_prefs;
#[path = "standalone_roundtrip/channel_selections.rs"]
mod channel_selections;
#[path = "standalone_roundtrip/devices.rs"]
mod devices;
#[path = "standalone_roundtrip/directory.rs"]
mod directory;
#[path = "standalone_roundtrip/files.rs"]
mod files;
#[path = "standalone_roundtrip/interrupted.rs"]
mod interrupted;
#[path = "standalone_roundtrip/kept.rs"]
mod kept;
#[path = "standalone_roundtrip/large_rosters.rs"]
mod large_rosters;
#[path = "standalone_roundtrip/large_saves.rs"]
mod large_saves;
#[path = "standalone_roundtrip/legacy.rs"]
mod legacy;
#[path = "standalone_roundtrip/lifecycle.rs"]
mod lifecycle;
#[path = "standalone_roundtrip/live.rs"]
mod live;
#[path = "standalone_roundtrip/long_body.rs"]
mod long_body;
#[path = "standalone_roundtrip/long_names.rs"]
mod long_names;
#[path = "standalone_roundtrip/management.rs"]
mod management;
#[path = "standalone_roundtrip/many_devices.rs"]
mod many_devices;
#[path = "standalone_roundtrip/messages.rs"]
mod messages;
#[path = "standalone_roundtrip/no_caps.rs"]
mod no_caps;
#[path = "standalone_roundtrip/public.rs"]
mod public;
#[path = "standalone_roundtrip/reactions.rs"]
mod reactions;
#[path = "standalone_roundtrip/role_pages.rs"]
mod role_pages;
#[path = "standalone_roundtrip/side_by_side.rs"]
mod side_by_side;
#[path = "standalone_roundtrip/unbounded.rs"]
mod unbounded;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

struct Keys {
    ca: Vec<u8>,
    cert: Vec<u8>,
    tls: Vec<u8>,
}
impl Keys {
    fn generate() -> Self {
        Self::for_names(vec!["127.0.0.1".to_owned()])
    }

    fn for_names(names: Vec<String>) -> Self {
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.distinguished_name
            .push(DnType::CommonName, "Loopback test CA");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
        let authority = KeyPair::generate().unwrap();
        let root = ca.self_signed(&authority).unwrap();
        let issuer = Issuer::new(ca, authority);
        let tls = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(names).unwrap();
        leaf.extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let cert = leaf.signed_by(&tls, &issuer).unwrap();
        Self {
            ca: root.der().to_vec(),
            cert: cert.der().to_vec(),
            tls: tls.serialize_der(),
        }
    }

    async fn start(&self, root: &Path) -> Running {
        self.start_with(root, Default::default()).await
    }

    async fn start_with(&self, root: &Path, live: mousse_spaces::LiveLimits) -> Running {
        self.serve("127.0.0.1:0".parse().unwrap(), root, live).await
    }

    async fn start_at(&self, addr: SocketAddr, root: &Path) -> Running {
        self.serve(addr, root, Default::default()).await
    }

    /// A server from before Stage W, and before replies and changes.
    async fn start_legacy(&self, root: &Path) -> Running {
        self.serve_with(
            "127.0.0.1:0".parse().unwrap(),
            root,
            Default::default(),
            true,
        )
        .await
    }

    async fn serve(
        &self,
        addr: SocketAddr,
        root: &Path,
        live: mousse_spaces::LiveLimits,
    ) -> Running {
        self.serve_with(addr, root, live, false).await
    }

    async fn serve_with(
        &self,
        addr: SocketAddr,
        root: &Path,
        live: mousse_spaces::LiveLimits,
        legacy: bool,
    ) -> Running {
        let signing = key(1);
        let server = Server::bind(
            addr,
            Service::open(root).unwrap(),
            self.cert.clone(),
            self.tls.clone(),
            signing,
            key(2).public_key(),
        )
        .await
        .unwrap()
        .with_live_limits(live);
        let server = if legacy {
            server.before_changes()
        } else {
            server
        };
        let endpoint = Endpoint::pinned(
            server.address().unwrap(),
            self.ca.clone(),
            pin(&self.cert).unwrap(),
            key(1).public_key(),
        );
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(server.run(async move {
            let _ = rx.await;
        }));
        Running {
            endpoint,
            stop,
            task,
        }
    }
}
/// The newest messages of a channel.
fn newest(channel: Id) -> List {
    List::newest(channel, 100)
}

struct Running {
    endpoint: Endpoint,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}
impl Running {
    async fn shutdown(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

async fn denied_history(e: &Endpoint, key: &SoftwareKey, group: Id, channel: Id) {
    let mut client = e.open(key, group).await.unwrap();
    assert!(matches!(
        client.list(&newest(channel)).await,
        Err(Error::Denied)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_roundtrip() {
    let root = tempfile::tempdir().unwrap();
    let outbox = tempfile::tempdir().unwrap();
    let file = outbox.path().join("pending");
    let keys = Keys::generate();
    let creator = key(2);
    let owner = key(3);
    let guest = key(4);
    let stranger = key(5);
    let other = key(6);
    let first = keys.start(root.path()).await;
    let e = &first.endpoint;
    let mut wrong = e.clone();
    if let Trust::Pinned { spki, .. } = &mut wrong.trust {
        spki[0] ^= 1;
    }
    assert!(matches!(
        wrong.open(&owner, [1; 16]).await,
        Err(Error::Trust)
    ));
    wrong = e.clone();
    wrong.server = stranger.public_key();
    assert!(matches!(
        wrong.open(&owner, [1; 16]).await,
        Err(Error::Trust)
    ));

    let create = || Owner::new([1; 16], "Alpha".into(), "Owner".into(), &owner);
    assert!(matches!(
        e.create(&stranger, [1; 16], create()).await,
        Err(Error::Denied)
    ));
    // The outer creator signature is valid, but the owner signed another op.
    assert!(matches!(
        e.create(&creator, [8; 16], create()).await,
        Err(Error::Denied)
    ));
    let mut malformed = create();
    malformed.name = " ".into();
    assert!(matches!(
        e.create(&creator, [1; 16], malformed).await,
        Err(Error::Denied)
    ));
    let a = e.create(&creator, [1; 16], create()).await.unwrap();
    assert_eq!(
        a.group,
        e.create(&creator, [1; 16], create()).await.unwrap().group
    );
    let b = e
        .create(
            &creator,
            [2; 16],
            Owner::new([2; 16], "Beta".into(), "Owner".into(), &other),
        )
        .await
        .unwrap();
    assert_ne!(a.group, b.group);
    assert!(matches!(
        e.open(&creator, a.group).await,
        Err(Error::Denied)
    ));
    assert!(matches!(e.open(&owner, b.group).await, Err(Error::Denied)));
    let mut admin = e.open(&owner, a.group).await.unwrap();
    assert_eq!(admin.member(), a.owner);
    let mut stale = e.open(&owner, a.group).await.unwrap();
    let private = admin
        .command([3; 16], Action::Private("Notes".into()))
        .await
        .unwrap()
        .unwrap();
    let invite = admin
        .command([4; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stale.command([9; 16], Action::Private("Old".into())).await,
        Err(Error::Stale)
    );
    assert!(matches!(
        e.join(&guest, b.group, invite, "Jo").await,
        Err(Error::Denied)
    ));
    let claim = e.join(&guest, a.group, invite, "Jo").await.unwrap();
    let repeated = e.join(&guest, a.group, invite, "Jo").await.unwrap();
    assert_eq!(claim.id, repeated.id);
    assert!(matches!(e.open(&guest, a.group).await, Err(Error::Denied)));
    let pending = admin.pending(None).await.unwrap().pop().unwrap();
    assert_eq!(claim.comparison(a.group), pending.comparison(a.group));
    assert_eq!(pending.applicant, guest.public_key());
    assert_eq!(pending.display, "Jo");
    let mut changed = pending.clone();
    changed.applicant = stranger.public_key();
    let mut second_admin = e.open(&owner, a.group).await.unwrap();
    assert!(matches!(
        second_admin
            .command(
                [5; 16],
                Action::Decide {
                    pending: changed,
                    approve: true
                }
            )
            .await,
        Err(Error::Denied)
    ));
    admin
        .command(
            [5; 16],
            Action::Decide {
                pending,
                approve: true,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        e.join(&stranger, a.group, invite, "Sam").await,
        Err(Error::Denied)
    ));
    assert!(matches!(e.open(&guest, b.group).await, Err(Error::Denied)));
    denied_history(e, &guest, a.group, private).await;
    denied_history(e, &guest, a.group, b.general).await;
    // Visible, hidden and reserved collisions have the same public result.
    for (device, name) in [(&owner, "notes"), (&guest, "Notes"), (&guest, "GENERAL")] {
        let mut client = e.open(device, a.group).await.unwrap();
        assert_eq!(
            client.command([20; 16], Action::Private(name.into())).await,
            Err(Error::NameUnavailable)
        );
    }
    let mut excluded = e.open(&guest, a.group).await.unwrap();
    let hidden = excluded.prepare(private, "Denied").unwrap();
    assert_eq!(
        excluded
            .transmit(&hidden)
            .await
            .unwrap()
            .acknowledge()
            .await,
        Err(Error::Denied)
    );
    assert!(admin.list(&newest(private)).await.unwrap().posts.is_empty());

    let mut sender = e.open(&guest, a.group).await.unwrap();
    let draft = sender.prepare(a.general, "First message").unwrap();
    draft.save(&file).unwrap();
    let record = draft.record();
    assert_eq!(record, std::fs::read(&file).unwrap());
    assert!(matches!(
        sender.restore_draft(&record, a.general, "changed"),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        admin.restore_draft(&record, a.general, "First message"),
        Err(Error::Denied)
    ));
    let id = draft.id();
    {
        // Keep the first socket alive without reading its ACK. Observe the
        // actual commit from a different principal before losing the reply.
        let _unread = sender.transmit(&draft).await.unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                let page = admin.list(&newest(a.general)).await.unwrap();
                if page.head == 1 {
                    assert_eq!(page.posts[0].id(), id);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }
    drop(sender);
    drop(draft);
    let saved = Draft::load(&file).unwrap();
    let mut reconnected = e.open(&guest, a.group).await.unwrap();
    assert_eq!(
        reconnected
            .restore_draft(&record, a.general, "First message")
            .unwrap()
            .id(),
        saved.id()
    );
    let ack = reconnected
        .transmit(&saved)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    assert_eq!((ack.id, ack.seq), (id, 1));
    first.shutdown().await;

    let restarted = keys.start(root.path()).await;
    let e = &restarted.endpoint;
    let mut reader = e.open(&guest, a.group).await.unwrap();
    let page = reader.list(&newest(a.general)).await.unwrap();
    assert_eq!((page.head, page.posts.len()), (1, 1));
    let post = &page.posts[0];
    assert_eq!((post.seq, post.committed), (1, ack.committed));
    assert_eq!(post.id(), id);
    assert_eq!(post.wrote.author, guest.public_key());
    assert_eq!(messages::words(post), "First message");
    assert!(e
        .open(&other, b.group)
        .await
        .unwrap()
        .list(&newest(b.general))
        .await
        .unwrap()
        .posts
        .is_empty());
    let mut admin = e.open(&owner, a.group).await.unwrap();
    let mut replay = e.open(&guest, a.group).await.unwrap();
    let revoked_invite = admin
        .command([7; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap()
        .unwrap();
    e.join(&stranger, a.group, revoked_invite, "Sam")
        .await
        .unwrap();
    admin
        .command([8; 16], Action::Withdraw(revoked_invite))
        .await
        .unwrap();
    assert!(admin.pending(None).await.unwrap().is_empty());
    assert!(matches!(
        e.join(&stranger, a.group, revoked_invite, "Sam").await,
        Err(Error::Denied)
    ));
    admin
        .command(
            [6; 16],
            Action::Revoke {
                member: reader.member(),
                device: reader.device_id(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        reader.list(&newest(a.general)).await,
        Err(Error::Denied)
    ));
    assert_eq!(
        replay.transmit(&saved).await.unwrap().acknowledge().await,
        Err(Error::Denied)
    );
    assert!(matches!(e.open(&guest, a.group).await, Err(Error::Denied)));
    assert_eq!(admin.list(&newest(a.general)).await.unwrap().head, 1);
    restarted.shutdown().await;
}

#[tokio::test]
async fn applicant_requests_are_scoped_and_first_decision_wins() {
    use PendingState::{Approved, Closed, Pending};
    let root = tempfile::tempdir().unwrap();
    let owner = key(3);
    let first = key(4);
    let second = key(5);
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&owner, [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let other = service
        .create(&owner, [2; 16], "Beta", "Owner")
        .unwrap()
        .group;
    drop(service);
    let running = Keys::generate().start(root.path()).await;
    let e = &running.endpoint;
    let mut admin = e.open(&owner, group).await.unwrap();
    let invite = admin
        .command([3; 16], Action::Invite(now().unwrap() + 60_000))
        .await
        .unwrap()
        .unwrap();
    let a = e.join(&first, group, invite, "First").await.unwrap();
    let b = e.join(&second, group, invite, "Second").await.unwrap();
    assert_eq!(e.pending_status(&first, group, a.id).await, Ok(Pending));
    for (device, target) in [(&second, group), (&first, other)] {
        assert_eq!(
            e.pending_status(device, target, a.id).await,
            Err(Error::Denied)
        );
        assert_eq!(
            e.cancel_pending(device, target, a.id).await,
            Err(Error::Denied)
        );
    }
    // The moderator has already prepared the approval when cancellation wins.
    let late = admin
        .prepare_command(
            [4; 16],
            Action::Decide {
                pending: a.clone(),
                approve: true,
            },
        )
        .unwrap();
    for _ in 0..2 {
        assert_eq!(e.cancel_pending(&first, group, a.id).await, Ok(Closed));
        assert_eq!(e.pending_status(&first, group, a.id).await, Ok(Closed));
    }
    assert!(matches!(
        e.join(&first, group, invite, "First").await,
        Err(Error::Denied)
    ));
    assert_eq!(
        admin
            .transmit_command(&late)
            .await
            .unwrap()
            .acknowledge()
            .await,
        Err(Error::Denied)
    );
    assert!(matches!(e.open(&first, group).await, Err(Error::Denied)));
    let mut admin = e.open(&owner, group).await.unwrap();
    let waiting = admin.pending(None).await.unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].id, b.id);
    admin
        .command(
            [5; 16],
            Action::Decide {
                pending: b.clone(),
                approve: true,
            },
        )
        .await
        .unwrap();
    for _ in 0..2 {
        assert_eq!(e.cancel_pending(&second, group, b.id).await, Ok(Approved));
        assert_eq!(e.pending_status(&second, group, b.id).await, Ok(Approved));
    }
    assert_eq!(
        e.pending_status(&first, group, b.id).await,
        Err(Error::Denied)
    );
    assert!(e.open(&second, group).await.is_ok());
    running.shutdown().await;
}

#[tokio::test]
async fn lost_command_reply_preserves_signed_revision_across_reconnect() {
    let root = tempfile::tempdir().unwrap();
    let outbox = tempfile::tempdir().unwrap();
    let path = outbox.path().join("command");
    let owner = key(3);
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&owner, [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let other = service
        .create(&owner, [2; 16], "Beta", "Owner")
        .unwrap()
        .group;
    drop(service);
    let running = Keys::generate().start(root.path()).await;
    let e = &running.endpoint;
    let mut first = e.open(&owner, group).await.unwrap();
    assert_eq!(first.revision().await.unwrap(), 1);
    let draft = first
        .prepare_command([3; 16], Action::Private("Notes".into()))
        .unwrap();
    draft.save(&path).unwrap();
    {
        let _unread = first.transmit_command(&draft).await.unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                if e.open(&owner, group)
                    .await
                    .unwrap()
                    .revision()
                    .await
                    .unwrap()
                    == 2
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }
    drop(first);
    drop(draft);
    assert!(e
        .open(&owner, other)
        .await
        .unwrap()
        .load_command(&path)
        .is_err());
    let mut second = e.open(&owner, group).await.unwrap();
    let saved = second.load_command(&path).unwrap();
    let id = second
        .transmit_command(&saved)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.revision().await.unwrap(), 2);
    second
        .command([4; 16], Action::Private("Later".into()))
        .await
        .unwrap();
    let mut later = e.open(&owner, group).await.unwrap();
    assert_eq!(later.revision().await.unwrap(), 3);
    assert_eq!(
        later
            .transmit_command(&saved)
            .await
            .unwrap()
            .acknowledge()
            .await,
        Ok(Some(id))
    );
    assert_eq!(later.revision().await.unwrap(), 3);
    later
        .command([5; 16], Action::Private("Third".into()))
        .await
        .unwrap();
    assert_eq!(later.revision().await.unwrap(), 4);
    assert_eq!(later.command_status(&saved).await, Ok(Some(id)));
    assert_eq!(later.revision().await.unwrap(), 4);
    assert_eq!(
        later
            .command([3; 16], Action::Private("Changed".into()))
            .await,
        Err(Error::Conflict)
    );
    running.shutdown().await;
}

#[tokio::test]
async fn channel_name_errors_require_creation_permission() {
    let root = tempfile::tempdir().unwrap();
    let owner = key(3);
    let guest = key(4);
    let mut store = Service::open(root.path()).unwrap();
    let group = store
        .create(&owner, [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let local = store.session(group, &owner).unwrap();
    local
        .apply(
            [2; 16],
            1,
            Command::Admit {
                key: guest.public_key(),
                display: "Jo".into(),
                admin: false,
            },
        )
        .unwrap();
    local
        .apply([3; 16], 2, Command::AllowChannelCreation(false))
        .unwrap();
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let op = [4; 16];
    let mut denied = e.open(&guest, group).await.unwrap();
    assert_eq!(
        denied.command(op, Action::Private(" ".into())).await,
        Err(Error::Denied)
    );
    for name in [" ", "line\nbreak", &"x".repeat(121)] {
        let mut client = e.open(&owner, group).await.unwrap();
        assert_eq!(
            client.command(op, Action::Private(name.into())).await,
            Err(Error::InvalidName)
        );
    }
    let mut client = e.open(&owner, group).await.unwrap();
    assert_eq!(client.revision().await.unwrap(), 3);
    assert!(client
        .command(op, Action::Private("  Notes  ".into()))
        .await
        .unwrap()
        .is_some());
    assert_eq!(client.revision().await.unwrap(), 4);
    assert_eq!(
        client
            .command([5; 16], Action::Private("notes".into()))
            .await,
        Err(Error::NameUnavailable)
    );
    server.shutdown().await;
}

#[tokio::test]
async fn group_permissions_bind_signed_retries_and_retire_only_member_invites() {
    let root = tempfile::tempdir().unwrap();
    let keys = Keys::generate();
    let owner = key(3);
    let guest = key(4);
    let applicant = key(5);
    let moderator = key(6);
    let mut store = Service::open(root.path()).unwrap();
    let group = store
        .create(&owner, [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    let other = store
        .create(&owner, [2; 16], "Beta", "Owner")
        .unwrap()
        .group;
    for (n, device, admin) in [(1u8, &guest, false), (2, &moderator, true)] {
        store
            .session(group, &owner)
            .unwrap()
            .apply(
                [n + 2; 16],
                u64::from(n),
                Command::Admit {
                    display: format!("Person {n}"),
                    key: device.public_key(),
                    admin,
                },
            )
            .unwrap();
    }
    drop(store);
    let server = keys.start(root.path()).await;
    let e = &server.endpoint;
    let policy = |channels, invites| Action::Permissions {
        members_can_add_channels: channels,
        members_can_invite: invites,
    };
    let expires = now().unwrap() + 600_000;
    let mut member = e.open(&guest, group).await.unwrap();
    let initial = member.group_info().await.unwrap();
    assert_eq!(initial.name, "Atlas");
    assert!(initial.members_can_add_channels && !initial.members_can_invite);
    assert_eq!(
        member.command([5; 16], Action::Invite(expires)).await,
        Err(Error::Denied)
    );
    let mut member = e.open(&guest, group).await.unwrap();
    assert_eq!(
        member.command([5; 16], policy(false, true)).await,
        Err(Error::Denied)
    );

    let mut admin = e.open(&moderator, group).await.unwrap();
    let mut stale = e.open(&owner, group).await.unwrap();
    let edit = admin.prepare_command([5; 16], policy(false, true)).unwrap();
    assert_eq!(
        admin
            .transmit_command(&edit)
            .await
            .unwrap()
            .acknowledge()
            .await,
        Ok(None)
    );
    assert_eq!(admin.revision().await.unwrap(), 4);
    assert_eq!(
        stale.command([6; 16], policy(true, false)).await,
        Err(Error::Stale)
    );
    let other_info = e
        .open(&owner, other)
        .await
        .unwrap()
        .group_info()
        .await
        .unwrap();
    assert!(other_info.members_can_add_channels && !other_info.members_can_invite);
    let mut member = e.open(&guest, group).await.unwrap();
    let info = member.group_info().await.unwrap();
    assert!(!info.members_can_add_channels && info.members_can_invite);
    assert_eq!(
        member
            .command([6; 16], Action::Private("Notes".into()))
            .await,
        Err(Error::Denied)
    );
    let mut member = e.open(&guest, group).await.unwrap();
    let issue = member
        .prepare_command([6; 16], Action::Invite(expires))
        .unwrap();
    let mine = member
        .transmit_command(&issue)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap()
        .unwrap();
    let pending = e.join(&applicant, group, mine, "Lee").await.unwrap();
    assert!(matches!(member.pending(None).await, Err(Error::Denied)));
    let decide = || Action::Decide {
        pending: pending.clone(),
        approve: true,
    };
    let mut member = e.open(&guest, group).await.unwrap();
    assert_eq!(member.command([7; 16], decide()).await, Err(Error::Denied));
    assert_eq!(admin.group_info().await.unwrap().revision, 5);
    let keep = admin
        .command([7; 16], Action::Invite(expires))
        .await
        .unwrap()
        .unwrap();
    let other_pending = e.join(&applicant, group, keep, "Lee").await.unwrap();
    let mut member = e.open(&guest, group).await.unwrap();
    assert_eq!(
        member.command([8; 16], Action::Withdraw(keep)).await,
        Err(Error::Denied)
    );
    let mut member = e.open(&guest, group).await.unwrap();
    admin.command([8; 16], policy(true, false)).await.unwrap();
    assert_eq!(member.command_status(&issue).await, Err(Error::Denied));
    assert_eq!(admin.command_status(&edit).await, Ok(None));
    assert_eq!(
        admin
            .transmit_command(&edit)
            .await
            .unwrap()
            .acknowledge()
            .await,
        Ok(None)
    );
    assert_eq!(admin.revision().await.unwrap(), 7);
    assert_eq!(
        admin.command([5; 16], policy(false, false)).await,
        Err(Error::Conflict)
    );
    server.shutdown().await;

    let restarted = keys.start(root.path()).await;
    let e = &restarted.endpoint;
    let mut admin = e.open(&owner, group).await.unwrap();
    let info = admin.group_info().await.unwrap();
    assert_eq!(info.revision, 7);
    assert!(info.members_can_add_channels && !info.members_can_invite);
    let queue = admin.pending(None).await.unwrap();
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].id, other_pending.id);
    admin.command([9; 16], policy(true, true)).await.unwrap();
    let mut member = e.open(&guest, group).await.unwrap();
    assert_eq!(member.command_status(&issue).await, Ok(Some(mine)));
    assert_eq!(member.revision().await.unwrap(), 8);
    assert!(matches!(
        e.join(&applicant, group, mine, "Lee").await,
        Err(Error::Denied)
    ));
    assert_eq!(
        e.pending_status(&applicant, group, pending.id).await,
        Err(Error::Denied)
    );
    assert_eq!(admin.command([10; 16], decide()).await, Err(Error::Denied));
    let mut admin = e.open(&owner, group).await.unwrap();
    admin
        .command(
            [10; 16],
            Action::Decide {
                pending: other_pending,
                approve: true,
            },
        )
        .await
        .unwrap();
    assert!(e.open(&applicant, group).await.is_ok());
    restarted.shutdown().await;
}

/// What somebody without access is told about a Group.
async fn told_a_stranger(endpoint: &Endpoint, group: Id) -> [Error; 4] {
    let stranger = key(4);
    let unknown = [9; 16];
    let joined = endpoint.join(&stranger, group, unknown, "Jo").await;
    let status = endpoint.pending_status(&stranger, group, unknown).await;
    let cancelled = endpoint.cancel_pending(&stranger, group, unknown).await;
    [
        endpoint.open(&stranger, group).await.err().unwrap(),
        joined.err().unwrap(),
        status.unwrap_err(),
        cancelled.unwrap_err(),
    ]
}

#[tokio::test]
async fn a_storage_failure_is_told_only_of_a_group_that_exists() {
    let root = tempfile::tempdir().unwrap();
    let owner = key(3);
    let group = Service::open(root.path())
        .unwrap()
        .create(&owner, [1; 16], "Atlas", "Owner")
        .unwrap();
    let server = Keys::generate().start(root.path()).await;
    let mut client = server.endpoint.open(&owner, group.group).await.unwrap();
    assert_eq!(client.list(&newest(group.general)).await.unwrap().head, 0);
    let refused = [const { Error::Denied }; 4];
    assert_eq!(
        told_a_stranger(&server.endpoint, group.group).await,
        refused
    );
    // Simulate the Group volume becoming unavailable after authentication.
    let directory = root.path().join("spaces").join(hex::encode(group.group));
    let offline = root.path().join("offline");
    // Windows refuses to move a folder holding the file the server keeps
    // open. A second link makes the store refuse that file and close it;
    // without the link the folder can then be moved.
    #[cfg(windows)]
    {
        let link = root.path().join("link");
        std::fs::hard_link(directory.join("space.sqlite"), &link).unwrap();
        assert!(matches!(
            server.endpoint.open(&owner, group.group).await,
            Err(Error::StorageUnavailable)
        ));
        std::fs::remove_file(link).unwrap();
    }
    std::fs::rename(&directory, &offline).unwrap();
    let fault = [const { Error::StorageUnavailable }; 4];
    assert_eq!(told_a_stranger(&server.endpoint, group.group).await, fault);
    assert_eq!(told_a_stranger(&server.endpoint, [9; 16]).await, refused);
    assert!(matches!(
        server.endpoint.open(&owner, group.group).await,
        Err(Error::StorageUnavailable)
    ));
    let result = client.list(&newest(group.general)).await;
    std::fs::rename(offline, directory).unwrap();
    assert!(matches!(result, Err(Error::StorageUnavailable)));
    assert!(server.endpoint.open(&owner, group.group).await.is_ok());
    server.shutdown().await;
}

/// People may have deleted since what the file from before still holds. The
/// week goes on while the server is off.
#[tokio::test]
async fn a_server_that_starts_removes_files_from_before_an_update_after_a_week() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let mut updated = |op: u8, days: u64| {
        let group = store.create(&key(3), [op; 16], "Atlas", "Owner").unwrap();
        let group = root.path().join("spaces").join(hex::encode(group.group));
        let copy = group.join("space.sqlite.before-update");
        let written = std::time::SystemTime::now() - Duration::from_secs(days * 24 * 60 * 60);
        let file = std::fs::File::create(&copy).unwrap();
        file.set_modified(written).unwrap();
        copy
    };
    let (old, young, older) = (updated(1, 7), updated(2, 6), updated(3, 70));
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    timeout(Duration::from_secs(20), async {
        while old.exists() || older.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    server.shutdown().await;
    assert!(young.exists());
}
