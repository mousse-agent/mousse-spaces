use std::process::Command;

#[test]
fn separate_invocations_reopen_and_authorize() {
    let root = tempfile::tempdir().unwrap();
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_mousse-spaces"))
            .current_dir(root.path())
            .args(args)
            .output()
            .unwrap()
    };
    let run = |args: &[&str]| {
        let out = invoke(args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    run(&["keygen", "owner.key"]);
    let bot = run(&["keygen", "bot.key"]);
    assert!(!invoke(&["keygen", "owner.key"]).status.success());
    let op = run(&["op"]);
    assert!(
        !invoke(&["data", "owner.key", "create", &op, "Atlas", "Mina"])
            .status
            .success()
    );
    std::fs::create_dir(root.path().join("data")).unwrap();
    let created = run(&["data", "owner.key", "create", &op, "Atlas", "Mina"]);
    let mut ids = created.split_whitespace();
    let group = ids.next().unwrap();
    let owner = ids.next().unwrap();
    assert!(!invoke(&["data", "bot.key", group, "show"]).status.success());
    run(&[
        "data",
        "owner.key",
        group,
        "apply",
        &run(&["op"]),
        "1",
        "bot",
        "Build",
        &bot,
    ]);
    run(&[
        "data",
        "owner.key",
        group,
        "apply",
        &run(&["op"]),
        "2",
        "channel",
        "Private",
        owner,
        "-",
    ]);
    assert!(run(&["data", "owner.key", group, "show"]).contains("Private"));
    let bot_view = run(&["data", "bot.key", group, "show"]);
    assert!(bot_view.contains("general"));
    assert!(!bot_view.contains("Private"));

    let jo = run(&["keygen", "jo.key"]);
    let admitted = run(&[
        "data",
        "owner.key",
        group,
        "apply",
        &run(&["op"]),
        "3",
        "member",
        "Jo",
        &jo,
    ]);
    let member = admitted.split_whitespace().next().unwrap();
    let admin = run(&["keygen", "admin.key"]);
    run(&[
        "data",
        "owner.key",
        group,
        "apply",
        &run(&["op"]),
        "4",
        "admin",
        "Sam",
        &admin,
    ]);
    let lookup = run(&["data", "owner.key", group, "device", member]);
    let (device, revision) = lookup.split_once(' ').unwrap();
    assert_eq!(revision, "5");
    assert!(run(&["data", "jo.key", group, "show"]).contains(device));
    for (key, target) in [
        ("jo.key", owner),
        ("admin.key", member),
        ("bot.key", member),
    ] {
        let denied = invoke(&["data", key, group, "device", target]);
        assert!(!denied.status.success());
        assert!(denied.stdout.is_empty());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("access_denied"));
    }
    assert!(!run(&["data", "admin.key", group, "show"]).contains(device));
    run(&[
        "data",
        "owner.key",
        group,
        "apply",
        &run(&["op"]),
        revision,
        "revoke",
        device,
    ]);
    assert!(!invoke(&["data", "jo.key", group, "show"]).status.success());
    assert!(!invoke(&["data", "owner.key", group, "device", member])
        .status
        .success());
}
