use super::*;
use spaces_core::Selection;

async fn post(e: &Endpoint, k: &SoftwareKey, group: Id, channel: Id) -> Result<(), Error> {
    let mut client = e.open(k, group).await.unwrap();
    let draft = client.prepare(channel, "Hello").unwrap();
    client
        .transmit(&draft)
        .await?
        .acknowledge()
        .await
        .map(|_| ())
}

#[tokio::test]
async fn admins_only_posting_and_personal_mutes() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo, sam, lee) = (key(3), key(4), key(5), key(6));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let local = store.session(g.group, &mina).unwrap();
    let mut ids = Vec::new();
    for (op, k, admin) in [(2u8, &jo, false), (3, &sam, true), (4, &lee, true)] {
        let admit = Command::Admit {
            display: "Person".into(),
            admin,
            key: k.public_key(),
        };
        ids.push(local.apply([op; 16], u64::from(op) - 1, admit).unwrap().id);
    }
    let design = local
        .apply(
            [5; 16],
            4,
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![g.owner, ids[0], ids[1]],
                bots: vec![],
            }),
        )
        .unwrap()
        .id;
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let posting = |admins_only| Action::SetPosting {
        channel: design,
        admins_only,
    };
    // An ordinary member, or an admin outside the channel, cannot change it.
    for k in [&jo, &lee] {
        let mut client = e.open(k, g.group).await.unwrap();
        assert_eq!(
            client.command([6; 16], posting(true)).await,
            Err(Error::Denied)
        );
    }
    // A draft made before the change is refused when it commits.
    let mut early = e.open(&jo, g.group).await.unwrap();
    let draft = early.prepare(design, "Before").unwrap();
    let mut admin = e.open(&sam, g.group).await.unwrap();
    assert_eq!(admin.command([7; 16], posting(true)).await, Ok(None));
    assert_eq!(admin.revision().await.unwrap(), 6);
    assert!(admin.channel_info(design).await.unwrap().admins_only);
    assert!(matches!(
        early.transmit(&draft).await.unwrap().acknowledge().await,
        Err(Error::Denied)
    ));
    assert_eq!(post(e, &jo, g.group, design).await, Err(Error::Denied));
    post(e, &jo, g.group, g.general).await.unwrap();
    post(e, &sam, g.group, design).await.unwrap();
    post(e, &mina, g.group, design).await.unwrap();

    // Mute is personal: no revision change and invisible to others.
    let mut member = e.open(&jo, g.group).await.unwrap();
    let mute = member
        .prepare_command(
            [8; 16],
            Action::Mute {
                channel: design,
                muted: true,
            },
        )
        .unwrap();
    let _unread = member.transmit_command(&mute).await.unwrap();
    let mut member = e.open(&jo, g.group).await.unwrap();
    assert_eq!(member.command_status(&mute).await, Ok(Some(design)));
    assert_eq!(member.revision().await.unwrap(), 6);
    assert!(member.channel_info(design).await.unwrap().muted);
    let mut admin = e.open(&sam, g.group).await.unwrap();
    assert!(!admin.channel_info(design).await.unwrap().muted);
    // Mute keeps access and messages, and needs access to the channel.
    assert_eq!(member.list(&newest(design)).await.unwrap().posts.len(), 2);
    let mut outsider = e.open(&lee, g.group).await.unwrap();
    assert_eq!(
        outsider
            .command(
                [9; 16],
                Action::Mute {
                    channel: design,
                    muted: true,
                },
            )
            .await,
        Err(Error::Denied)
    );
    server.shutdown().await;
}

#[tokio::test]
async fn mute_and_group_commands_share_one_receipt_per_operation() {
    let root = tempfile::tempdir().unwrap();
    let (mina, jo) = (key(3), key(4));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let local = store.session(g.group, &mina).unwrap();
    let admit = Command::Admit {
        display: "Jo".into(),
        admin: false,
        key: jo.public_key(),
    };
    let jo_id = local.apply([2; 16], 1, admit).unwrap().id;
    let design = local
        .apply(
            [3; 16],
            2,
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![g.owner, jo_id],
                bots: vec![],
            }),
        )
        .unwrap()
        .id;
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let mute = |muted| Action::Mute {
        channel: design,
        muted,
    };

    // One ID cannot commit both a Group command and a mute, in either order.
    let mut owner = e.open(&mina, g.group).await.unwrap();
    owner
        .command([4; 16], Action::SetRetention(5))
        .await
        .unwrap();
    assert_eq!(
        owner.command([4; 16], mute(true)).await,
        Err(Error::Conflict)
    );
    let mut owner = e.open(&mina, g.group).await.unwrap();
    owner.command([5; 16], mute(true)).await.unwrap();
    assert_eq!(
        owner.command([5; 16], Action::SetRetention(6)).await,
        Err(Error::Conflict)
    );

    // A burst of later mutes never evicts a receipt whose signature is fresh.
    let mut member = e.open(&jo, g.group).await.unwrap();
    let first = member.prepare_command([6; 16], mute(true)).unwrap();
    member
        .transmit_command(&first)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    for n in 0..70u8 {
        let mut op = [7; 16];
        op[0] = n;
        member.command(op, mute(n % 2 == 0)).await.unwrap();
    }
    assert!(!member.channel_info(design).await.unwrap().muted);
    member
        .transmit_command(&first)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    assert!(!member.channel_info(design).await.unwrap().muted);

    // A send that already committed is answered before the posting check.
    let draft = member.prepare(design, "Before").unwrap();
    let sent = member
        .transmit(&draft)
        .await
        .unwrap()
        .acknowledge()
        .await
        .unwrap();
    let mut owner = e.open(&mina, g.group).await.unwrap();
    owner
        .command(
            [8; 16],
            Action::SetPosting {
                channel: design,
                admins_only: true,
            },
        )
        .await
        .unwrap();
    let mut member = e.open(&jo, g.group).await.unwrap();
    assert_eq!(
        member
            .transmit(&draft)
            .await
            .unwrap()
            .acknowledge()
            .await
            .unwrap(),
        sent
    );
    server.shutdown().await;
}
