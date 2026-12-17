use super::*;

const ME: Id = [1; 16];
const TARGET: Id = [5; 16];
const OP: Id = [4; 16];

fn roundtrip(action: Action, verb: &str, payload: Vec<(u64, Value)>) -> Action {
    let (v, body) = action.parts(ME);
    assert_eq!(v, verb);
    assert_eq!(body, pack(payload));
    let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    Action::parse(verb, &body, OP, k.public_key(), Some(ME)).unwrap()
}

#[test]
fn management_actions_have_canonical_payloads() {
    let a = roundtrip(
        Action::RemoveMember(TARGET),
        "member.remove",
        vec![(1, Bytes(TARGET.to_vec()))],
    );
    assert!(matches!(a, Action::RemoveMember(TARGET)));
    let a = roundtrip(
        Action::SetAdmin {
            member: TARGET,
            admin: true,
        },
        "member.role",
        vec![(1, Bytes(TARGET.to_vec())), (2, Text("admin".into()))],
    );
    assert!(matches!(
        a,
        Action::SetAdmin {
            member: TARGET,
            admin: true
        }
    ));
    let a = roundtrip(
        Action::SetAdmin {
            member: TARGET,
            admin: false,
        },
        "member.role",
        vec![(1, Bytes(TARGET.to_vec())), (2, Text("member".into()))],
    );
    assert!(matches!(
        a,
        Action::SetAdmin {
            member: TARGET,
            admin: false
        }
    ));
    let a = roundtrip(
        Action::Rename("Atlas".into()),
        "group.rename",
        vec![(1, Text("Atlas".into()))],
    );
    assert!(matches!(a, Action::Rename(n) if n == "Atlas"));
    let a = roundtrip(
        Action::AllowChannelCreation(false),
        "group.channel_creation",
        vec![(1, Uint(0))],
    );
    assert!(matches!(a, Action::AllowChannelCreation(false)));
}

#[test]
fn management_actions_reject_malformed_or_unscoped_payloads() {
    let k = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
    let parse = |verb, body: Vec<(u64, Value)>, member| {
        Action::parse(verb, &pack(body), OP, k.public_key(), member)
    };
    let id = || Bytes(TARGET.to_vec());
    assert!(parse("member.remove", vec![(1, id())], None).is_err());
    assert!(parse("member.remove", vec![(1, Bytes(vec![1; 15]))], Some(ME)).is_err());
    assert!(parse("member.remove", vec![(1, id()), (2, Uint(0))], Some(ME)).is_err());
    for role in ["owner", "Admin", "", "bot"] {
        let body = vec![(1, id()), (2, Text(role.into()))];
        assert!(parse("member.role", body, Some(ME)).is_err(), "{role}");
    }
    assert!(parse("member.role", vec![(1, id()), (2, Uint(1))], Some(ME)).is_err());
    assert!(parse("member.role", vec![(1, id())], Some(ME)).is_err());
    assert!(parse("member.admin", vec![(1, id()), (2, Uint(1))], Some(ME)).is_err());
    assert!(parse("group.rename", vec![(1, Uint(1))], Some(ME)).is_err());
    assert!(parse("group.channel_creation", vec![(1, Uint(2))], Some(ME)).is_err());
}
