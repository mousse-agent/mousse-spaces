//! Store tests for account devices. The Net checks run through
//! [`testing::Double`], a stand-in with the same contract as the
//! `mousse-net-core` functions it replaces (TODO(mousse-net#231)).
use super::testing::{binding, Double};
use super::*;
use crate::{random_id, Service, SoftwareKey};
use spaces_core::{wire::account::Register, Command};

pub(crate) fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

pub(crate) struct Fixture {
    _dir: tempfile::TempDir,
    pub service: Service,
    pub group: Id,
    pub owner: Id,
    pub general: Id,
}

impl Fixture {
    pub fn new() -> Self {
        // Sessions check F3 suspension against this thread's clock.
        crate::clock::set(Some(T0));
        let dir = tempfile::tempdir().unwrap();
        let mut service = Service::open(dir.path()).unwrap();
        let g = service.create(&key(1), [1; 16], "Atlas", "Mina").unwrap();
        Self {
            _dir: dir,
            service,
            group: g.group,
            owner: g.owner,
            general: g.general,
        }
    }

    pub fn session(&self, k: &SoftwareKey) -> Session<'_> {
        self.service.session(self.group, k).unwrap()
    }

    pub fn db(&self) -> rusqlite::Connection {
        self.service.database(self.group).unwrap()
    }

    /// Another device of `member`, as add-device would have bound it.
    pub fn add_device(&self, member: Id, k: &SoftwareKey) -> Id {
        let device = random_id().unwrap();
        self.db()
            .execute(
                "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
                params![device, member, k.public_key().as_bytes().as_slice()],
            )
            .unwrap();
        self.service.close(self.group);
        device
    }

    /// A new member admitted by the owner under `display`.
    pub fn admit(&self, k: &SoftwareKey, display: &str) -> Id {
        let s = self.session(&key(1));
        let revision = s.view().unwrap().revision;
        s.apply(
            random_id().unwrap(),
            revision,
            Command::Admit {
                display: display.into(),
                key: k.public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id
    }

    pub fn device_of(&self, k: &SoftwareKey) -> (Id, Id) {
        let roster = self.session(k).view().unwrap().people.unwrap();
        (roster.me, roster.device)
    }

    pub fn register(&self, k: &SoftwareKey, tag: [u8; 16], tag_key_id: [u8; 16]) -> Result<()> {
        let (member, device) = self.device_of(k);
        let statement = RevokeStatement {
            group: self.group,
            member,
            device,
        }
        .signed(k);
        self.session(k).register_account_device(&Register {
            tag,
            tag_key_id,
            statement,
            binding: binding(endpoint_of(k), self.group, k.public_key()),
        })
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.db().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    pub fn revoked(&self, device: Id) -> bool {
        self.db()
            .query_row("SELECT revoked FROM devices WHERE id=?", [device], |r| {
                r.get(0)
            })
            .unwrap()
    }
}

/// A distinct endpoint id per test key.
pub(crate) fn endpoint_of(k: &SoftwareKey) -> Endpoint {
    k.public_key().as_bytes()[1..17].try_into().unwrap()
}

fn policy(e: Error) -> spaces_core::Error {
    match e {
        Error::Policy(p) => p,
        other => panic!("expected a policy refusal, got {other:?}"),
    }
}

#[test]
fn the_first_registration_wins_and_another_tag_key_id_must_adopt_it() {
    let f = Fixture::new();
    let second = key(2);
    f.add_device(f.owner, &second);
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    f.verify(&key(1));
    // The same registration again answers the same.
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    assert!(matches!(
        f.register(&second, [11; 16], [8; 16]),
        Err(Error::Account(Refusal::TagKeyMismatch))
    ));
    assert_eq!(f.count("SELECT count(*) FROM account_devices"), 1);
    // After adopting the member's tag key, the second device registers.
    f.register(&second, [11; 16], [7; 16]).unwrap();
    assert_eq!(
        f.count("SELECT count(*) FROM account_devices WHERE device IS NOT NULL"),
        2
    );
}

#[test]
fn a_device_from_before_the_feature_registers_on_first_run() {
    let f = Fixture::new();
    // Added by hand (add-device) long before account devices existed.
    let old = key(3);
    let device = f.add_device(f.owner, &old);
    f.register(&old, [12; 16], [7; 16]).unwrap();
    let bound: Id = f
        .db()
        .query_row(
            "SELECT device FROM account_devices WHERE tag=?",
            [[12u8; 16]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(bound, device);
}

#[test]
fn registration_needs_its_own_statement_and_binding() {
    let f = Fixture::new();
    let k = key(1);
    let (member, device) = f.device_of(&k);
    let s = f.session(&k);
    let good = |statement: Vec<u8>, binding: Vec<u8>| Register {
        tag: [10; 16],
        tag_key_id: [7; 16],
        statement,
        binding,
    };
    // A statement for another device.
    let other = RevokeStatement {
        group: f.group,
        member,
        device: [9; 16],
    }
    .signed(&k);
    let bind = binding(endpoint_of(&k), f.group, k.public_key());
    assert_eq!(
        policy(
            s.register_account_device(&good(other, bind.clone()))
                .unwrap_err()
        ),
        Denied
    );
    // A statement signed by another key.
    let foreign = RevokeStatement {
        group: f.group,
        member,
        device,
    }
    .signed(&key(9));
    assert_eq!(
        policy(s.register_account_device(&good(foreign, bind)).unwrap_err()),
        Denied
    );
    // A binding for another Group registers, but never verifies against a
    // list: the device has no access, and a refresh whose binding check
    // fails grants nothing and keeps refusing it.
    let statement = RevokeStatement {
        group: f.group,
        member,
        device,
    }
    .signed(&k);
    let wrong = binding(endpoint_of(&k), [0; 16], k.public_key());
    s.register_account_device(&good(statement, wrong)).unwrap();
    assert!(f.service.session(f.group, &k).is_err());
    let l = list(1, T0 + HOUR, &[&k]);
    assert_eq!(policy(f.refresh(&k, &l, T0).unwrap_err()), Denied);
    assert_eq!(f.fresh_until(&k), None);
    assert!(f.service.session(f.group, &k).is_err());
    assert_eq!(f.count("SELECT count(*) FROM member_account"), 0);
}

#[test]
fn removal_revokes_the_bound_device_once_and_marks_the_tag_removed() {
    let f = Fixture::new();
    let second = key(2);
    let device = f.add_device(f.owner, &second);
    f.register(&second, [11; 16], [7; 16]).unwrap();
    let s = f.session(&key(1));
    let before = s.view().unwrap().revision;
    assert_eq!(s.remove_account_device([11; 16]).unwrap(), Some(device));
    assert!(f.revoked(device));
    assert!(s.view().unwrap().revision > before);
    // Idempotent.
    assert_eq!(s.remove_account_device([11; 16]).unwrap(), None);
    // The removed device has no session, and its tag never binds again.
    assert!(f.service.session(f.group, &second).is_err());
    assert_eq!(
        f.count(
            "SELECT removed FROM account_devices WHERE tag=x'0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'"
        ),
        1
    );
}

#[test]
fn removing_an_unknown_tag_marks_it_removed_for_later() {
    let f = Fixture::new();
    let s = f.session(&key(1));
    assert_eq!(s.remove_account_device([20; 16]).unwrap(), None);
    let late = key(5);
    f.add_device(f.owner, &late);
    assert_eq!(
        policy(f.register(&late, [20; 16], [7; 16]).unwrap_err()),
        Denied
    );
}

#[test]
fn the_owners_last_device_cannot_be_removed_and_nothing_changes() {
    let f = Fixture::new();
    f.register(&key(1), [10; 16], [7; 16]).unwrap();
    f.verify(&key(1));
    let s = f.session(&key(1));
    assert_eq!(
        policy(s.remove_account_device([10; 16]).unwrap_err()),
        Denied
    );
    assert_eq!(
        f.count("SELECT count(*) FROM account_devices WHERE removed"),
        0
    );
    assert!(f.service.session(f.group, &key(1)).is_ok());
}

#[test]
fn a_departing_member_takes_its_tags_and_statements_along() {
    let f = Fixture::new();
    let bob = key(2);
    let member = f.admit(&bob, "Bob");
    f.register(&bob, [30; 16], [8; 16]).unwrap();
    f.verify(&bob);
    let s = f.session(&bob);
    let revision = s.view().unwrap().revision;
    s.apply([40; 16], revision, Command::RemoveMember(member))
        .unwrap();
    assert_eq!(f.count("SELECT count(*) FROM account_devices"), 0);
    assert_eq!(f.count("SELECT count(*) FROM member_tag_keys"), 0);
}

/// Rules 1-2: devices with the same display name, the same device name and
/// the same address but no linkage stay separate members, and nothing one is
/// given reaches the other.
#[test]
fn rule_1_2_same_display_name_without_linkage_stays_separate() {
    let f = Fixture::new();
    let a = key(2);
    let b = key(3);
    let ma = f.admit(&a, "Sam");
    let mb = f.admit(&b, "Sam");
    assert_ne!(ma, mb);
    // Registering one under the account does not touch the other, even
    // with the same tag and tag key id.
    f.register(&a, [50; 16], [9; 16]).unwrap();
    f.register(&b, [50; 16], [9; 16]).unwrap();
    f.verify(&a);
    f.verify(&b);
    assert_eq!(
        f.count("SELECT count(DISTINCT member) FROM account_devices"),
        2
    );
    // A right given to one does not reach the other.
    let owner = f.session(&key(1));
    let revision = owner.view().unwrap().revision;
    owner
        .apply(
            [41; 16],
            revision,
            Command::SetAdmin {
                member: ma,
                admin: true,
            },
        )
        .unwrap();
    let people = owner.view().unwrap().people.unwrap().members;
    let role = |m: Id| people.iter().find(|p| p.id == m).unwrap().role.clone();
    assert_eq!(role(ma), "admin");
    assert_eq!(role(mb), "member");
    // A bot of one is neither removable by nor owned by the other.
    let sa = f.session(&a);
    let revision = sa.view().unwrap().revision;
    let bot = sa
        .apply(
            [42; 16],
            revision,
            Command::RegisterBot {
                name: "Helper".into(),
                key: key(60).public_key(),
            },
        )
        .unwrap()
        .id;
    let sb = f.session(&b);
    let revision = sb.view().unwrap().revision;
    assert_eq!(
        policy(
            sb.apply([43; 16], revision, Command::RemoveBot(bot))
                .unwrap_err()
        ),
        Denied
    );
    let bots = sb.view().unwrap().people.unwrap().bots;
    assert!(bots.iter().all(|x| x.id != bot || x.owner == ma));
    // B removing "its" tag never revokes A's device.
    let (_, da) = f.device_of(&a);
    sb.remove_account_device([50; 16]).unwrap();
    assert!(!f.revoked(da));
}

/// The base clock of list tests, Unix ms.
pub(crate) const T0: u64 = 1_000_000_000_000;
pub(crate) const HOUR: u64 = 3_600_000;
pub(crate) const ACCOUNT: [u8; 16] = [0xAA; 16];

pub(crate) fn chain() -> Vec<Vec<u8>> {
    vec![b"generation 1".to_vec()]
}

/// A list at `sequence` (epoch 1) naming `computers`, signed under [`chain`].
pub(crate) fn list(sequence: u64, not_after: u64, computers: &[&SoftwareKey]) -> Vec<u8> {
    super::testing::TestList {
        signer: chain()[0].clone(),
        account: ACCOUNT,
        epoch: 1,
        sequence,
        not_after,
        endpoints: computers
            .iter()
            .map(|k| (endpoint_of(k), COMPUTER))
            .collect(),
    }
    .encode()
}

impl Fixture {
    /// A list (sequence 1) naming every key the registration tests use, so
    /// `k`'s binding verifies and the device has access.
    pub fn verify(&self, k: &SoftwareKey) {
        let keys: Vec<SoftwareKey> = (1..=9).map(key).collect();
        let named: Vec<&SoftwareKey> = keys.iter().collect();
        self.refresh(k, &list(1, T0 + 20 * HOUR, &named), T0)
            .unwrap();
    }

    /// Present `list` for `k`'s device: on its session while it has access,
    /// else through `Login::AccountOpen` (a registered device has none until
    /// a list verifies its binding).
    pub fn refresh(&self, k: &SoftwareKey, list: &[u8], now: u64) -> Result<()> {
        match self.service.session(self.group, k) {
            Ok(s) => s.refresh_account_device(&Double, list, &chain(), now),
            Err(_) => self.account_open(k, list, now),
        }
    }

    pub fn account_open(&self, k: &SoftwareKey, list: &[u8], now: u64) -> Result<()> {
        use spaces_core::wire::{account::Refresh, Challenge, Frame, Login, Proof};
        let login = Login::AccountOpen(Refresh {
            list: list.to_vec(),
            chain: chain(),
            list_digest: None,
        });
        let challenge = Challenge {
            client: [1; 32],
            nonce: [2; 32],
            expires: 60_000,
        };
        let frame = Frame {
            kind: login.request_kind().into(),
            id: [3; 16],
            group: Some(self.group),
            body: login.body(&challenge, Some(self.group), [3; 16], k),
        };
        let proof = Proof::verify(&frame, challenge, 1).unwrap();
        self.service.account_open(&Double, &proof, now).map(|_| ())
    }

    /// Read without a session: a suspended device has none.
    pub fn fresh_until(&self, k: &SoftwareKey) -> Option<i64> {
        self.db()
            .query_row(
                "SELECT a.fresh_until FROM account_devices a JOIN devices d ON d.id=a.device
                 WHERE d.pub=?",
                [k.public_key().as_bytes().as_slice()],
                |r| r.get(0),
            )
            .unwrap()
    }
}

/// A registered device whose binding no list has verified yet has no access
/// at all: no session, no reads or sends on a session it already had, no
/// ticket, and it is sealed to nothing. A list naming another computer
/// keeps refusing it; one that verifies its binding lets it in.
#[test]
fn an_unverified_registration_has_no_access_until_a_list_verifies_it() {
    let f = Fixture::new();
    let w2 = key(2);
    let device = f.add_device(f.owner, &w2);
    // A session opened before registering.
    let earlier = f.session(&w2);
    assert!(earlier.view().is_ok());
    f.register(&w2, [11; 16], [7; 16]).unwrap();
    assert!(f.service.session(f.group, &w2).is_err());
    assert!(earlier.view().is_err());
    let msg = spaces_core::wire::Message {
        group: f.group,
        id: [12; 16],
        channel: f.general,
        member: f.owner,
        author: w2.public_key(),
        created: 1,
        text: "hello".into(),
    }
    .signed(&w2)
    .unwrap();
    assert!(earlier.send(&msg, 1).is_err());
    assert!(earlier
        .issue_device_ticket(
            &spaces_core::wire::account::Issue {
                tag: [20; 16],
                id: [30; 16],
                hash: [0; 32],
            },
            T0,
        )
        .is_err());
    let db = f.db();
    let filter = unsuspended(&db, T0).unwrap();
    let sealable: bool = db
        .query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM devices d WHERE d.id=?{filter})"),
            [device],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!sealable);
    // A list that does not name W2: its binding fails, nothing is granted.
    assert!(f.refresh(&w2, &list(1, T0 + HOUR, &[&key(1)]), T0).is_err());
    assert!(f.service.session(f.group, &w2).is_err());
    assert_eq!(f.fresh_until(&w2), None);
    // A list that names it verifies the binding.
    f.refresh(&w2, &list(1, T0 + HOUR, &[&key(1), &w2]), T0)
        .unwrap();
    assert!(f.service.session(f.group, &w2).is_ok());
}
