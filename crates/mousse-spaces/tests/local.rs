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

/// A malformed managed call is refused with usage, even when a directory
/// named `--managed` exists and the count fits the standalone form.
#[test]
fn malformed_managed_serve_is_a_usage_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("--managed")).unwrap();
    for args in [
        &["serve", "--managed", "127.0.0.1:0", "c", "k", "s", "x"][..],
        &[
            "serve-public",
            "--managed",
            "0.0.0.0:0",
            "h",
            "c",
            "k",
            "s",
            "x",
        ][..],
        &["serve", "--managed"][..],
        &["serve-public", "--managed", "r", "0.0.0.0:0", "h"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_mousse-spaces"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.starts_with("Local operator CLI."), "{args:?}: {err}");
    }
}
