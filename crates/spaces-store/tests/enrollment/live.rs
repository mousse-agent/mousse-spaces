use super::*;

#[test]
fn live_reads_share_a_checked_file_but_never_an_old_answer() {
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
    let live = |n: u8| service.remote_live(&proof(g.group, &key(n), Login::Open));
    for n in 1..=4 {
        assert_eq!(live(n).unwrap().revision().unwrap(), 4);
    }
    // The next poll sees each change, whoever kept the file open.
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
    assert!(matches!(service.remote_live(&status), Err(Policy(Denied))));

    // Damage is found as soon as a request has closed the shared file.
    live(1).unwrap();
    service.close_live(Some(g.group));
    let db = offline(root.path(), g.group);
    db.execute("UPDATE members SET role='member'", []).unwrap();
    drop(db);
    assert!(matches!(live(1), Err(spaces_store::Error::Invalid)));
}
