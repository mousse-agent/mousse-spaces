use rusqlite::Connection;
use spaces_core::{
    wire::{Challenge, Frame, Login, Proof},
    Error::Denied,
    Id,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};
use std::path::Path;

fn key(byte: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[byte; 32]).unwrap()
}

fn proof(group: Id, device: &SoftwareKey, login: Login) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let id = [3; 16];
    let frame = Frame {
        kind: "auth".into(),
        id,
        group: Some(group),
        body: login.body(&challenge, Some(group), id, device),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

fn join(group: Id, device: &SoftwareKey, invite: Id) -> Proof {
    proof(
        group,
        device,
        Login::Join {
            invite,
            display: "Jo".into(),
        },
    )
}

fn offline(root: &Path, group: Id) -> Connection {
    Connection::open(
        root.join("spaces")
            .join(hex::encode(group))
            .join("space.sqlite"),
    )
    .unwrap()
}

#[test]
fn version_one_rejects_open_and_join_before_querying_enrollment_tables() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let group = service
        .create(&key(1), [1; 16], "Atlas", "Owner")
        .unwrap()
        .group;
    drop(service);
    let db = offline(root.path(), group);
    db.execute_batch(
        "DROP VIEW live_invites;
         DROP TABLE pending;
         DROP TABLE invites;
         DROP TABLE messages;
         PRAGMA user_version=1;",
    )
    .unwrap();
    drop(db);

    let service = Service::open(root.path()).unwrap();
    assert!(matches!(
        service.remote(&proof(group, &key(1), Login::Open)),
        Err(Policy(Denied))
    ));
    assert!(matches!(
        service.request_join(&join(group, &key(2), [5; 16]), 1),
        Err(Policy(Denied))
    ));
    assert_eq!(
        service
            .session(group, &key(1))
            .unwrap()
            .view()
            .unwrap()
            .revision,
        1
    );
}
