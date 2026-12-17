use super::*;

#[tokio::test]
async fn management_commands_travel_signed_and_lost_replies_resolve_by_status() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let jo = key(4);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let member = store
        .session(g.group, &mina)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                admin: false,
                key: jo.public_key(),
            },
        )
        .unwrap()
        .id;
    drop(store);

    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    for (op, action) in [
        (3, Action::Rename("Other".into())),
        (4, Action::AllowChannelCreation(false)),
        (
            5,
            Action::SetAdmin {
                member,
                admin: true,
            },
        ),
    ] {
        // A denial closes the session, so each attempt opens a new one.
        let mut guest = e.open(&jo, g.group).await.unwrap();
        assert_eq!(guest.command([op; 16], action).await, Err(Error::Denied));
    }

    let mut owner = e.open(&mina, g.group).await.unwrap();
    assert_eq!(owner.revision(), 2);
    assert_eq!(
        owner.command([6; 16], Action::Rename("Orbit".into())).await,
        Ok(None)
    );
    assert_eq!(
        owner
            .command([7; 16], Action::AllowChannelCreation(false))
            .await,
        Ok(None)
    );
    let draft = owner
        .prepare_command(
            [8; 16],
            Action::SetAdmin {
                member,
                admin: true,
            },
        )
        .unwrap();
    {
        // The reply is never read.
        let _unread = owner.transmit_command(&draft).await.unwrap();
        timeout(Duration::from_secs(10), async {
            while e.open(&mina, g.group).await.unwrap().revision() != 5 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }
    drop(owner);
    let mut owner = e.open(&mina, g.group).await.unwrap();
    assert_eq!(owner.command_status(&draft).await, Ok(None));
    assert_eq!(owner.revision(), 5);

    let mut stale = e.open(&mina, g.group).await.unwrap();
    owner
        .command([9; 16], Action::RemoveMember(member))
        .await
        .unwrap();
    assert_eq!(
        stale.command([10; 16], Action::Rename("Late".into())).await,
        Err(Error::Stale)
    );
    server.shutdown().await;
}
