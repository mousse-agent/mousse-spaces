use super::*;

#[test]
fn bounded_binary_frames_and_replies() {
    let mut out = Vec::new();
    let large = json!({"text":"a".repeat(FRAME)});
    reply(&mut out, 17, Ok(large), false).unwrap();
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
fn a_large_reply_is_whole_again_once_its_parts_are_joined() {
    // Quotes and wide characters: the most escaping, and cuts inside a character.
    let large = json!({"text":"\"\u{1F600}a".repeat(FRAME / 4)});
    let mut out = Vec::new();
    reply(&mut out, 17, Ok(large.clone()), true).unwrap();
    let (mut reader, mut joined, mut parts) = (&out[..], String::new(), 0);
    loop {
        let first = reader[0];
        reader = &reader[1..];
        let data = frame(&mut reader, first).unwrap();
        let part: Value = serde_json::from_slice(&data[1..]).unwrap();
        assert_eq!((&part["re"], &part["n"]), (&json!(17), &json!(parts)));
        joined.push_str(part["part"].as_str().unwrap());
        parts += 1;
        if part["more"] == false {
            break;
        }
    }
    assert!(reader.is_empty() && parts > 2);
    assert_eq!(serde_json::from_str::<Value>(&joined).unwrap(), large);

    // A small reply and an error keep their one frame.
    for result in [Ok(json!({"a":1})), Err("limit")] {
        let (mut whole, mut plain) = (Vec::new(), Vec::new());
        reply(&mut whole, 17, result.clone(), true).unwrap();
        reply(&mut plain, 17, result, false).unwrap();
        assert_eq!(whole, plain);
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

#[tokio::test(flavor = "current_thread")]
async fn a_slow_parent_gets_every_notice_in_order() {
    let (q, all) = (Queue::default(), 3 * QUEUED);
    q.open(1, "g1");
    q.open(2, "g2");
    let filling = tokio::spawn({
        let q = q.clone();
        async move {
            for n in 0..all {
                assert!(q.push(1, json!({"n":n,"watchId":"1"})).await);
            }
            // Room again only after the last ones: this one never gets any.
            q.push(1, json!({"n":"never"})).await
        }
    });
    let idle = || async {
        for _ in 0..2 * QUEUED {
            tokio::task::yield_now().await;
        }
    };
    idle().await;
    assert_eq!(q.lock().items.len(), QUEUED);
    // Another watch does not wait for this one.
    assert!(q.push(2, json!({"n":"other"})).await);
    let mut told = Vec::new();
    while told.len() < all - QUEUED + 1 {
        let next = q.next().await;
        told.push(q.take_if_current(next).unwrap()["n"].clone());
        tokio::task::yield_now().await;
    }
    let other = told.iter().position(|n| n == "other").unwrap();
    told.remove(other);
    assert_eq!(told, (0..all - QUEUED).map(Value::from).collect::<Vec<_>>());

    // The end is the last word: what still waits is dropped, also outside.
    idle().await;
    assert_eq!(q.lock().items.len(), QUEUED);
    assert_eq!(q.unwatch("g1"), vec![1]);
    assert!(!filling.await.unwrap());
    let last = q.take_watches(&[1]);
    assert_eq!((last.len(), &last[0]["reason"]), (1, &json!("ended")));
    assert_eq!(q.lock().live.len(), 1);
}
