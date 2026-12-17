use spaces_core::{
    wire::{Action, Mutation},
    Error::*,
};
use spaces_store::{Error::Policy, Service, SoftwareKey};
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn a_pruned_mute_operation_id_is_never_reused() {
    let t0 = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let a = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let g = store.create(&a, [1; 16], "Group", "Owner").unwrap();
    let owner = store.session(g.group, &a).unwrap();
    let sign = |op: [u8; 16], revision: u64, action: Action, now: u64| {
        Mutation {
            op,
            revision: Some(revision),
            action,
        }
        .signed(&a, Some(g.group), Some(g.owner), now + 60_000)
    };
    let mute = |muted| Action::Mute {
        channel: g.general,
        muted,
    };
    let reused = [0xaa; 16];
    owner
        .apply_signed(&sign(reused, 1, mute(true), t0), t0)
        .unwrap();
    // More than ten minutes later, 64 newer mutes push its receipt out.
    let t1 = t0 + 11 * 60_000;
    for n in 0..64u8 {
        let mut op = [0xbb; 16];
        op[0] = n;
        owner
            .apply_signed(&sign(op, 1, mute(n % 2 == 0), t1), t1)
            .unwrap();
    }
    // A fresh signature with the old ID is refused for every command kind.
    assert!(matches!(
        owner.apply_signed(&sign(reused, 1, Action::SetRetention(3), t1), t1),
        Err(Policy(Conflict))
    ));
    assert!(matches!(
        owner.apply_signed(&sign(reused, 1, mute(true), t1), t1),
        Err(Policy(Conflict))
    ));
}
