use super::*;

#[test]
fn requests_share_a_checked_file_but_never_an_old_answer() {
    let root = tempfile::tempdir().unwrap();
    let mut service = Service::open(root.path()).unwrap();
    let g = service.create(&key(1), [1; 16], "Atlas", "Owner").unwrap();
    let owner = service.session(g.group, &key(1)).unwrap();
    let mut people = Vec::new();
    for n in 2..=4 {
        let admit = Command::Admit {
            display: format!("Person {n}"),
            key: key(n).public_key(),
            admin: false,
        };
        let id = owner.apply([n; 16], u64::from(n) - 1, admit).unwrap().id;
        people.push(id);
    }
    let live = |n: u8| service.remote(&proof(g.group, &key(n), Login::Open));
    for n in 1..=4 {
        assert_eq!(live(n).unwrap().revision().unwrap(), 4);
    }
    // The next request sees each change, whoever kept the file open.
    let held = live(3).unwrap();
    owner
        .apply([9; 16], 4, Command::RemoveMember(people[0]))
        .unwrap();
    assert!(matches!(live(2), Err(Policy(Denied))));
    assert_eq!(live(4).unwrap().revision().unwrap(), 5);
    owner
        .apply([10; 16], 5, Command::RemoveMember(people[1]))
        .unwrap();
    assert!(matches!(held.revision(), Err(Policy(Denied))));
    // A stranger, a bot and another purpose get nothing from it either.
    assert!(matches!(live(8), Err(Policy(Denied))));
    let status = proof(g.group, &key(1), Login::PendingStatus([1; 16]));
    assert!(matches!(service.remote(&status), Err(Policy(Denied))));

    // The file is checked when it is opened. Refusing a stranger does not
    // open it again, so nobody without access can make the server do so.
    let db = offline(root.path(), g.group);
    db.execute_batch(
        "PRAGMA foreign_keys=OFF;
         INSERT INTO channel_members VALUES(randomblob(16),randomblob(16));",
    )
    .unwrap();
    drop(db);
    assert!(matches!(live(8), Err(Policy(Denied))));
    assert_eq!(live(1).unwrap().view().unwrap().revision, 6);
    service.close(g.group);
    assert!(matches!(live(1), Err(spaces_store::Error::Invalid)));
}
