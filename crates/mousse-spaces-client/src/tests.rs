use super::*;

#[test]
fn bounded_binary_frames_and_replies() {
    let mut out = Vec::new();
    reply(&mut out, 17, Ok(json!({"text":"a".repeat(LIMIT)}))).unwrap();
    let data = frame(&mut &out[1..], out[0]).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&data[1..]).unwrap(),
        json!({"re":17,"error":"limit"})
    );
    for bad in [
        &[0, 0, 0, 0][..],
        &[0, 4, 0, 1],
        &[0, 0, 0, 3, 1],
        &[0, 0, 0, 3, 2, 123, 125],
    ] {
        assert!(frame(&mut &bad[1..], bad[0]).is_err());
    }
}

#[test]
fn envelopes_and_handshake_are_closed_objects() {
    for raw in [
        r#"{"id":1,"op":"hello","op":"hello","input":{}}"#,
        r#"{"id":-1,"op":"hello","input":{}}"#,
        r#"{"id":1,"op":"hello","input":{},"extra":0}"#,
        r#"[1,"hello",{}]"#,
    ] {
        assert!(object::<Request<'_>>(raw).is_err());
    }
    assert!(hello("[1]").is_err());
    assert!(hello(r#"{"version":1,"version":1}"#).is_err());
    assert!(hello(r#"{"version":1,"extra":0}"#).is_err());
    assert!(hello(r#"{"version":2,"extra":0}"#).is_err());
    assert!(hello(r#"{"version":"1"}"#).is_err());
    assert!(hello("{}").is_err());
    for version in [0, 3, 4, u32::MAX as u64] {
        assert_eq!(
            hello(&json!({ "version": version }).to_string()),
            Err("unsupported")
        );
    }
    // Version 1 keeps exactly its original five operations.
    assert_eq!(
        hello(r#"{"version":1}"#).unwrap().0,
        json!({"version":1,"capabilities":[
            "groups.list","groups.info","groups.channels.info","groups.open","groups.send"
        ]})
    );
    assert_eq!(
        hello(r#"{"version":2}"#).unwrap().0,
        json!({"version":2,"capabilities":CAPABILITIES.as_slice()})
    );
}
