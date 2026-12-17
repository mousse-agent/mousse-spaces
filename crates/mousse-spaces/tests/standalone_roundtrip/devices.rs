use super::*;

#[tokio::test]
async fn a_member_adds_approves_lists_and_revokes_a_device() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let jo = key(4);
    let laptop = key(7);
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let jo_id = store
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

    // Applying alone grants nothing.
    let request = e.add_device(&laptop, g.group, jo_id).await.unwrap();
    assert_eq!(request.applicant, laptop.public_key());
    assert!(matches!(e.open(&laptop, g.group).await, Err(Error::Denied)));
    // Retrying the same application returns the same request.
    assert_eq!(
        e.add_device(&laptop, g.group, jo_id).await.unwrap().id,
        request.id
    );
    // An existing key cannot apply as a new device.
    assert!(matches!(
        e.add_device(&mina, g.group, jo_id).await,
        Err(Error::Denied)
    ));

    // Another member, even the owner, cannot approve Jo's device.
    let approve = Action::ApproveDevice {
        request: request.id,
        applicant: laptop.public_key(),
    };
    let mut owner = e.open(&mina, g.group).await.unwrap();
    assert!(owner
        .devices(None, false)
        .await
        .unwrap()
        .requests
        .is_empty());
    assert_eq!(
        owner
            .command(
                [3; 16],
                Action::ApproveDevice {
                    request: request.id,
                    applicant: laptop.public_key(),
                },
            )
            .await,
        Err(Error::Denied)
    );

    let mut phone = e.open(&jo, g.group).await.unwrap();
    let listed = phone.devices(None, false).await.unwrap();
    assert_eq!(listed.requests, std::slice::from_ref(&request));
    assert_eq!(listed.devices.len(), 1);
    assert!(listed.devices[0].current);
    // The approval names the exact applicant key.
    assert_eq!(
        phone
            .command(
                [4; 16],
                Action::ApproveDevice {
                    request: request.id,
                    applicant: key(9).public_key(),
                },
            )
            .await,
        Err(Error::Denied)
    );
    let mut phone = e.open(&jo, g.group).await.unwrap();
    let added = phone.command([5; 16], approve).await.unwrap().unwrap();

    let mut second = e.open(&laptop, g.group).await.unwrap();
    assert_eq!(second.member(), jo_id);
    assert_eq!(second.device_id(), added);
    let listed = second.devices(None, false).await.unwrap();
    assert!(listed.requests.is_empty());
    assert_eq!(listed.devices.len(), 2);
    assert!(listed.devices.iter().any(|d| d.id == added && d.current));

    // Jo's first device revokes the new one; the key can never reapply.
    let mut phone = e.open(&jo, g.group).await.unwrap();
    phone
        .command(
            [6; 16],
            Action::Revoke {
                member: jo_id,
                device: added,
            },
        )
        .await
        .unwrap();
    assert!(matches!(e.open(&laptop, g.group).await, Err(Error::Denied)));
    assert!(matches!(
        e.add_device(&laptop, g.group, jo_id).await,
        Err(Error::Denied)
    ));
    let listed = phone.devices(None, true).await.unwrap();
    assert!(listed.devices.iter().any(|d| d.id == added && d.revoked));

    // A removed member cannot gain a device, and an open request dies with it.
    let tablet = key(10);
    let late = e.add_device(&tablet, g.group, jo_id).await.unwrap();
    let mut owner = e.open(&mina, g.group).await.unwrap();
    owner
        .command([7; 16], Action::RemoveMember(jo_id))
        .await
        .unwrap();
    assert!(matches!(
        e.add_device(&key(11), g.group, jo_id).await,
        Err(Error::Denied)
    ));
    assert!(matches!(e.open(&tablet, g.group).await, Err(Error::Denied)));
    assert!(matches!(e.open(&jo, g.group).await, Err(Error::Denied)));
    let _ = late;
    server.shutdown().await;
}

#[tokio::test]
async fn revoking_any_device_of_a_member_drops_its_pending_requests() {
    let root = tempfile::tempdir().unwrap();
    let mina = key(3);
    let (phone, laptop, tablet) = (key(4), key(7), key(10));
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&mina, [1; 16], "Atlas", "Mina").unwrap();
    let jo = store
        .session(g.group, &mina)
        .unwrap()
        .apply(
            [2; 16],
            1,
            Command::Admit {
                display: "Jo".into(),
                admin: false,
                key: phone.public_key(),
            },
        )
        .unwrap()
        .id;
    drop(store);
    let server = Keys::generate().start(root.path()).await;
    let e = &server.endpoint;
    let first = e.add_device(&laptop, g.group, jo).await.unwrap();
    let approve = |r: &spaces_client::DeviceRequest, k: &SoftwareKey| Action::ApproveDevice {
        request: r.id,
        applicant: k.public_key(),
    };
    let mut p = e.open(&phone, g.group).await.unwrap();
    let laptop_id = p
        .command([3; 16], approve(&first, &laptop))
        .await
        .unwrap()
        .unwrap();
    let pending = e.add_device(&tablet, g.group, jo).await.unwrap();
    let mut p = e.open(&phone, g.group).await.unwrap();
    p.command(
        [4; 16],
        Action::Revoke {
            member: jo,
            device: laptop_id,
        },
    )
    .await
    .unwrap();
    // The surviving device cannot approve a link opened before the revocation.
    assert!(p.devices(None, false).await.unwrap().requests.is_empty());
    assert_eq!(
        p.command([5; 16], approve(&pending, &tablet)).await,
        Err(Error::Denied)
    );
    assert!(matches!(e.open(&tablet, g.group).await, Err(Error::Denied)));
    server.shutdown().await;
}
