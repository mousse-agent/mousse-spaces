//! Long names end to end (`long-names-v1`, docs/groups-wire-caps.md section
//! 5): two peers that read long names write and read them whole; a peer
//! that does not gets them shortened and is kept within the old limits
//! locally, its connection still usable; an older client reads them too.
use super::*;
use spaces_core::{
    rights::MAX_ROLE_NAME, shortened, wire::FEATURE_LONG_NAMES, Selection, MAX_LABEL_CHARS,
};

/// Every name this client declares, and `long-names-v1`.
fn long_names() -> &'static [&'static str] {
    let mut names = spaces_client::hello_names().to_vec();
    names.push(FEATURE_LONG_NAMES);
    Box::leak(names.into_boxed_slice())
}

/// Mina's Group with Jo, seeded before the server opens the store: (group,
/// Mina's member ID, Jo's member ID).
fn seed(root: &Path) -> (Id, Id, Id) {
    let mut store = Service::open(root).unwrap();
    let g = store.create(&key(3), [1; 16], "Atlas", "Mina").unwrap();
    let jo = Command::Admit {
        display: "Jo".into(),
        admin: false,
        key: key(4).public_key(),
    };
    let jo = store
        .session(g.group, &key(3))
        .unwrap()
        .apply([2; 16], 1, jo)
        .unwrap()
        .id;
    (g.group, g.owner, jo)
}

// One thread, so the hello names set on it reach every connection.
#[tokio::test]
async fn a_long_name_round_trips_between_peers_that_read_long_names() {
    let root = tempfile::tempdir().unwrap();
    let (group, mina_id, jo_id) = seed(root.path());
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let (mina_key, jo_key) = (key(3), key(4));
    let group_name = format!("Atlas {}", "a".repeat(400));
    let channel_name = format!("Plans {}", "\u{1f980}".repeat(300));

    spaces_client::set_hello_names_on_this_thread(Some(long_names()));
    let mut mina = e.open(&mina_key, group).await.unwrap();
    assert!(mina.supports_long_names());
    mina.command([10; 16], Action::Rename(group_name.clone()))
        .await
        .unwrap();
    let selection = Selection {
        name: channel_name.clone(),
        members: vec![mina_id, jo_id],
        bots: vec![],
    };
    let channel = mina
        .command([11; 16], Action::CreateChannel(selection))
        .await
        .unwrap()
        .unwrap();
    let mut jo = e.open(&jo_key, group).await.unwrap();
    assert_eq!(jo.group_info().await.unwrap().name, group_name);
    let read = jo.channel_info(channel).await.unwrap();
    assert_eq!(read.summary.name, channel_name);

    // Without `long-names-v1`: shortened, and kept within the old limits
    // before anything is sent.
    spaces_client::set_hello_names_on_this_thread(None);
    let mut jo = e.open(&jo_key, group).await.unwrap();
    assert!(!jo.supports_long_names());
    assert_eq!(
        jo.group_info().await.unwrap().name,
        shortened(&group_name, MAX_LABEL_CHARS)
    );
    let shown = jo.channel_info(channel).await.unwrap().summary.name;
    assert_eq!(shown, shortened(&channel_name, MAX_LABEL_CHARS));
    let refused = jo
        .command([12; 16], Action::Rename("b".repeat(MAX_LABEL_CHARS + 1)))
        .await;
    assert_eq!(refused, Err(Error::InvalidName));
    assert_eq!(
        jo.group_info().await.unwrap().name,
        shortened(&group_name, MAX_LABEL_CHARS)
    );

    // An older client, declaring nothing, reads them shortened as well.
    let mut older = e.clone();
    older.declare_features = false;
    let mut old = older.open(&jo_key, group).await.unwrap();
    assert_eq!(
        old.group_info().await.unwrap().name,
        shortened(&group_name, MAX_LABEL_CHARS)
    );
}

/// Role names have no character limit for peers with `long-names-v1`, like
/// every other name. Without it a writer stays within 64 characters, reads
/// role names shortened to 64, and saving one back shortened keeps it whole.
#[tokio::test]
async fn a_long_role_name_round_trips_between_peers_that_read_long_names() {
    let root = tempfile::tempdir().unwrap();
    let (group, mina_id, jo_id) = seed(root.path());
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let (mina_key, jo_key) = (key(3), key(4));
    let role_name = format!("Reviewers {}", "\u{1f980}".repeat(300));
    let role = [7; 16];
    let save = |name: &str, members: Vec<Id>| Action::SaveRole {
        role,
        name: name.into(),
        members,
    };

    spaces_client::set_hello_names_on_this_thread(Some(long_names()));
    let mut mina = e.open(&mina_key, group).await.unwrap();
    mina.command([20; 16], save(&role_name, vec![mina_id]))
        .await
        .unwrap();
    let mut jo = e.open(&jo_key, group).await.unwrap();
    let read = jo.roles().await.unwrap();
    assert_eq!(read.roles[0].name, role_name);

    spaces_client::set_hello_names_on_this_thread(None);
    let mut mina = e.open(&mina_key, group).await.unwrap();
    let shown = mina.roles().await.unwrap().roles[0].name.clone();
    assert_eq!(shown, shortened(&role_name, MAX_ROLE_NAME));
    let refused = mina
        .command(
            [21; 16],
            save(&"r".repeat(MAX_ROLE_NAME + 1), vec![mina_id]),
        )
        .await;
    assert_eq!(refused, Err(Error::InvalidName));
    // Adding Jo from here sends the name back shortened: it stays whole.
    mina.command([22; 16], save(&shown, vec![mina_id, jo_id]))
        .await
        .unwrap();
    spaces_client::set_hello_names_on_this_thread(Some(long_names()));
    let mut jo = e.open(&jo_key, group).await.unwrap();
    let read = jo.roles().await.unwrap();
    assert_eq!(read.roles[0].name, role_name);
    assert_eq!(read.roles[0].members.len(), 2);
    spaces_client::set_hello_names_on_this_thread(None);
}
