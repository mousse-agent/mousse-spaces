use spaces_core::{
    wire::{
        messages::{Content, List},
        Message, FRAME,
    },
    Command,
    Error::*,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};

#[test]
fn signed_replay_requires_live_authority() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let b = SoftwareKey::from_secret_bytes(&[2; 32]).unwrap();
    let g = store.create(&a, [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &a).unwrap();
    let member = owner
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                key: b.public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id;
    let jo = store.session(g.group, &b).unwrap();
    let mut m = Message {
        group: g.group,
        channel: g.general,
        id: [3; 16],
        member,
        author: b.public_key(),
        created: 180_001,
        text: "First".into(),
    };
    let raw = m.signed(&b).unwrap();
    let mut corrupt = raw.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(matches!(jo.send(&corrupt, 60_001), Err(Policy(Denied))));
    m.member = g.owner;
    assert!(matches!(
        jo.send(&m.signed(&b).unwrap(), 60_001),
        Err(Policy(Denied))
    ));
    m.member = member;
    m.group = [0; 16];
    assert!(matches!(
        jo.send(&m.signed(&b).unwrap(), 60_001),
        Err(Policy(Denied))
    ));
    m.group = g.group;
    assert!(matches!(owner.send(&raw, 60_001), Err(Policy(Denied))));
    let ack = jo.send(&raw, 60_001).unwrap();
    assert_eq!(ack.committed, 60_001);
    assert_eq!(ack, jo.send(&raw, 60_000).unwrap());
    m.id = [5; 16];
    assert!(matches!(
        jo.send(&m.signed(&b).unwrap(), 60_000),
        Err(Policy(Denied))
    ));
    m.id = [3; 16];
    m.text = "Other".into();
    assert!(matches!(
        jo.send(&m.signed(&b).unwrap(), 60_000),
        Err(Policy(Conflict))
    ));
    let (device, revision) = owner.member_device(member).unwrap();
    owner
        .apply([4; 16], revision, Command::RevokeDevice(device))
        .unwrap();
    assert!(matches!(jo.send(&raw, 60_001), Err(Policy(Denied))));
    assert!(jo
        .listing(&List::newest(g.general, 1), FRAME, 60_001)
        .is_err());
    let page = owner
        .listing(&List::newest(g.general, 1), FRAME, 60_001)
        .unwrap();
    assert_eq!(page.head, 1);
    assert_eq!(page.messages.len(), 1);
    let sent = Content::Sent {
        signed: raw,
        body: None,
    };
    assert_eq!(page.messages[0].content, sent);
}
