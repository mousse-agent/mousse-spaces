use super::*;

const ME: Id = [1; 16];
const GROUP: Id = [2; 16];
const CHANNEL: Id = [3; 16];
const OP: Id = [4; 16];

fn sign_action(action: Action, signer: &SoftwareKey) -> Vec<u8> {
    Mutation {
        op: OP,
        revision: Some(8),
        action,
    }
    .signed(signer, Some(GROUP), Some(ME), 100)
}

fn verify(raw: &[u8], signer: &SoftwareKey) -> Result<Action> {
    let mutation = Mutation::verify(raw, signer.public_key(), Some(GROUP), Some(ME), 1)?;
    assert_eq!(mutation.op, OP);
    assert_eq!(mutation.revision, Some(8));
    Ok(mutation.action)
}

#[test]
fn signed_selections_are_sorted_and_self_only_creation_keeps_legacy_bytes() {
    let signer = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let spec = Selection {
        name: "Design".into(),
        members: vec![[7; 16], ME],
        bots: vec![[9; 16], [5; 16]],
    };
    let create = sign_action(Action::CreateChannel(spec.clone()), &signer);
    let update = sign_action(Action::UpdateChannel(CHANNEL, spec), &signer);
    let Action::CreateChannel(created) = verify(&create, &signer).unwrap() else {
        panic!()
    };
    let Action::UpdateChannel(id, updated) = verify(&update, &signer).unwrap() else {
        panic!()
    };
    assert_eq!(id, CHANNEL);
    for selection in [created, updated] {
        assert_eq!(selection.name, "Design");
        assert_eq!(selection.members, [ME, [7; 16]]);
        assert_eq!(selection.bots, [[5; 16], [9; 16]]);
    }
    let old = sign_action(Action::Private("Notes".into()), &signer);
    let explicit = Selection {
        name: "Notes".into(),
        members: vec![ME],
        bots: vec![],
    };
    assert_eq!(
        old,
        sign_action(Action::CreateChannel(explicit.clone()), &signer)
    );
    assert!(matches!(verify(&old,&signer), Ok(Action::Private(n)) if n=="Notes"));
    let edit = sign_action(Action::UpdateChannel(CHANNEL, explicit), &signer);
    assert!(
        matches!(verify(&edit,&signer),Ok(Action::UpdateChannel(CHANNEL,s)) if s.bots.is_empty())
    );
}

#[test]
fn reject_malformed_signed_replacements_without_filling_in_defaults() {
    let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let me = || Array(vec![bytes(&ME)]);
    let none = || Array(vec![]);
    for target in [None, Some(bytes(&[0; 15])), Some(Uint(0))] {
        let mut body = vec![(2, text("N")), (3, me()), (4, none())];
        if let Some(value) = target {
            body.push((1, value));
        }
        assert!(
            Action::parse("channel.update", &pack(body), OP, k.public_key(), Some(ME)).is_err()
        );
    }
    let bad = [
        vec![(1, text("N")), (2, me())],
        vec![(1, text("N")), (3, none())],
        vec![(1, text("N")), (2, none()), (3, none())],
        vec![(1, text("N")), (2, Array(vec![bytes(&GROUP)])), (3, none())],
        vec![
            (1, text("N")),
            (2, Array(vec![bytes(&ME), bytes(&ME)])),
            (3, none()),
        ],
        vec![
            (1, text("N")),
            (2, Array(vec![bytes(&GROUP), bytes(&ME)])),
            (3, none()),
        ],
        vec![(1, text("N")), (2, me()), (3, Array(vec![bytes(&[0; 15])]))],
        vec![(1, text("N")), (2, me()), (3, Array(vec![Uint(1)]))],
        vec![
            (1, text("N")),
            (2, me()),
            (3, Array(vec![bytes(&GROUP), bytes(&GROUP)])),
        ],
        vec![
            (1, text("N")),
            (2, me()),
            (3, Array(vec![bytes(&GROUP), bytes(&ME)])),
        ],
        vec![(1, text("N")), (2, me()), (3, none()), (4, Uint(0))],
    ];
    for fields in bad {
        for update in [false, true] {
            let mut payload = fields.clone();
            if update {
                for (key, _) in &mut payload {
                    *key += 1;
                }
                payload.push((1, bytes(&CHANNEL)));
            }
            let verb = if update {
                "channel.update"
            } else {
                "channel.create"
            };
            let raw = sign(
                pack(vec![
                    (1, text("mousse-spaces-command-v1")),
                    (2, Uint(1)),
                    (3, bytes(&GROUP)),
                    (4, bytes(&OP)),
                    (5, key(k.public_key())),
                    (6, text(verb)),
                    (7, Bytes(pack(payload))),
                    (8, Uint(8)),
                    (9, Uint(100)),
                ]),
                &k,
            );
            assert!(verify(&raw, &k).is_err());
        }
    }
}

#[test]
fn only_a_channel_selection_may_outgrow_the_control_frame() {
    let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let ids = |n: usize| {
        (0..n)
            .map(|i| (i as u128).to_be_bytes())
            .collect::<Vec<_>>()
    };
    let mut spec = Selection {
        name: format!("{:>4096}", "x"),
        members: ids(300),
        bots: ids(300),
    };
    spec.members[0] = ME;
    let raw = sign_action(Action::UpdateChannel(CHANNEL, spec.clone()), &k);
    let frame = Frame {
        kind: "command".into(),
        id: OP,
        group: Some(GROUP),
        body: pack(vec![(1, bytes(&raw))]),
    };
    assert!(frame.encode().len() <= CONTROL);
    assert!(verify(&raw, &k).is_ok());
    for extra in [true, false] {
        let mut large = spec.clone();
        if extra {
            large.members = ids(5_000);
            large.members[0] = ME;
            large.members.sort_unstable();
        } else {
            large.bots = ids(5_000)
        }
        for action in [
            Action::CreateChannel(large.clone()),
            Action::UpdateChannel(CHANNEL, large.clone()),
        ] {
            let raw = sign_action(action, &k);
            assert!(raw.len() > CONTROL && verify(&raw, &k).is_ok());
        }
    }
    let long = "x".repeat(CONTROL);
    assert!(verify(&sign_action(Action::Rename(long), &k), &k).is_err());
}
