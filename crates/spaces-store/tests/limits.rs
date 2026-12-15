use spaces_core::{wire::Message, Command::*, Id};
use spaces_store::{GroupUsage, Service, SoftwareKey};

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn admit(n: u8) -> spaces_core::Command {
    Admit {
        display: "Jo".into(),
        key: key(n).public_key(),
        admin: false,
    }
}

fn message(group: Id, channel: Id, member: Id, device: u8, id: u8, text: &str) -> Vec<u8> {
    Message {
        group,
        channel,
        member,
        author: key(device).public_key(),
        id: [id; 16],
        created: 1,
        text: text.into(),
    }
    .signed(&key(device))
    .unwrap()
}

#[test]
fn logical_v1_counts_retained_rows_and_utf8_once() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(1), [1; 16], "Café", "Owner").unwrap();
    let owner = store.session(g.group, &key(1)).unwrap();
    let mut usage = GroupUsage {
        accounting_version: 1,
        active_people: 1,
        logical_bytes: 319 + 5 + 5,
    };
    assert_eq!(store.usage(g.group).unwrap(), usage);
    let bot = owner
        .apply(
            [2; 16],
            1,
            RegisterBot {
                name: "🤖".into(),
                key: key(3).public_key(),
            },
        )
        .unwrap();
    usage.logical_bytes += 114 + 4 + 137;
    assert_eq!(store.usage(g.group).unwrap(), usage);
    let jo = owner.apply([3; 16], 2, admit(2)).unwrap();
    usage.active_people += 1;
    usage.logical_bytes += 18 + 2 + 98 + 137;
    let signed = message(g.group, g.general, jo.id, 2, 4, "Hello");
    let member = store.session(g.group, &key(2)).unwrap();
    member.send(&signed, 1).unwrap();
    member.send(&signed, 2).unwrap();
    usage.logical_bytes += 169 + signed.len() as u64;
    assert_eq!(store.usage(g.group).unwrap(), usage);
    owner.apply([5; 16], 3, RemoveBot(bot.id)).unwrap();
    owner.apply([6; 16], 4, RemoveMember(jo.id)).unwrap();
    usage.active_people -= 1;
    usage.logical_bytes += 2 * 137;
    drop(store);
    assert_eq!(
        Service::open(root.path()).unwrap().usage(g.group).unwrap(),
        usage
    );
}
