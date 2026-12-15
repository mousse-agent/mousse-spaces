use spaces_store::{Service, SoftwareKey};

#[test]
fn restart_and_file_binding() {
    let root = tempfile::tempdir().unwrap();
    let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let mut service = Service::open(root.path()).unwrap();
    assert!(Service::open(root.path()).is_err());
    let first = service.create(&key, [1; 16], "Atlas", "Mina").unwrap();
    let second = service.create(&key, [2; 16], "Atlas", "Mina").unwrap();
    assert_ne!(first.group, second.group);
    assert_ne!(first.owner, second.owner);
    assert_ne!(first.general, second.general);
    drop(service);

    let mut service = Service::open(root.path()).unwrap();
    assert_eq!(
        first,
        service.create(&key, [1; 16], "Atlas", "Mina").unwrap()
    );
    assert!(service.create(&key, [1; 16], "Other", "Mina").is_err());
    assert!(service.session([0; 16], &key).is_err());
    assert!(!root.path().join("spaces").join("0".repeat(32)).exists());
    drop(service);

    let file = |id| {
        root.path()
            .join("spaces")
            .join(hex::encode(id))
            .join("space.sqlite")
    };
    let tmp = root.path().join("swap");
    std::fs::rename(file(first.group), &tmp).unwrap();
    std::fs::rename(file(second.group), file(first.group)).unwrap();
    std::fs::rename(tmp, file(second.group)).unwrap();
    let service = Service::open(root.path()).unwrap();
    assert!(service.session(first.group, &key).is_err());
    assert!(service.session(second.group, &key).is_err());
}
