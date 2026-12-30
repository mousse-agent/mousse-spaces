//! `role.list` in pages (`role-pages`): a client reads every role, more
//! than one frame of them, as one list at one revision.
use super::*;
use spaces_core::wire::FEATURE_LONG_NAMES;

fn long_names() -> &'static [&'static str] {
    let mut names = spaces_client::hello_names().to_vec();
    names.push(FEATURE_LONG_NAMES);
    Box::leak(names.into_boxed_slice())
}

// One thread, so the hello names set on it reach every connection.
#[tokio::test]
async fn a_client_reads_more_roles_than_one_frame_holds() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let s = store.session(g.group, &mina).unwrap();
    for i in 0..50u8 {
        let rev = s.view().unwrap().revision;
        let save = Command::SaveRole {
            role: [i + 1; 16],
            name: format!("Role {i}"),
            members: vec![g.owner],
        };
        s.apply([100 + i; 16], rev, save).unwrap();
    }
    drop(store);
    let db = rusqlite::Connection::open(
        root.path()
            .join("spaces")
            .join(hex::encode(g.group))
            .join("space.sqlite"),
    )
    .unwrap();
    db.execute(
        "UPDATE roles SET name=name || ' ' || replace(hex(zeroblob(4000)),'00','r')",
        [],
    )
    .unwrap();
    for m in 0..200u16 {
        let mut member = [0xee; 16];
        member[..2].copy_from_slice(&m.to_be_bytes());
        db.execute(
            "INSERT INTO role_members(role,member) SELECT id,? FROM roles",
            [member],
        )
        .unwrap();
    }
    drop(db);
    let server = Keys::generate().start(root.path()).await;
    spaces_client::set_hello_names_on_this_thread(Some(long_names()));
    let mut client = server.endpoint.open(&mina, g.group).await.unwrap();
    let list = client.roles().await.unwrap();
    assert_eq!(list.roles.len(), 50);
    assert!(list.roles.windows(2).all(|w| w[0].id < w[1].id));
    for role in &list.roles {
        assert!(role.name.len() > 4000);
        assert_eq!(role.members.len(), 201);
    }
    // More than one frame of them: one reply could not have carried them.
    let whole = spaces_core::wire::roles::RoleList {
        revision: list.revision,
        roles: list.roles.clone(),
    };
    assert!(whole.encode().len() > spaces_core::wire::FRAME);
    spaces_client::set_hello_names_on_this_thread(None);
}
