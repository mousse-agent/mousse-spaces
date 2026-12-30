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

#[test]
fn queue_merges_updates_and_never_ends_with_limit() {
    let q = Queue::default();
    q.open(1, "g1");
    // Plain messages coalesce to the newest head per channel.
    for seq in 1..=500u64 {
        assert!(q.push(
            1,
            json!({"ev":"groups.changed","groupId":"g1","channelId":"c1",
                "reason":"message","head":seq.to_string(),"watchId":"1"})
        ));
    }
    assert_eq!(q.lock().items.len(), 1);
    assert_eq!(q.lock().items[0].1["head"], "500");

    // Read marks keep the highest maxRead per channel.
    assert!(q.push(
        1,
        json!({"ev":"groups.changed","groupId":"g1","channelId":"c1",
            "reason":"read","maxRead":"10","watchId":"1"})
    ));
    assert!(q.push(
        1,
        json!({"ev":"groups.changed","groupId":"g1","channelId":"c1",
            "reason":"read","maxRead":"4","watchId":"1"})
    ));
    assert!(q.push(
        1,
        json!({"ev":"groups.changed","groupId":"g1","channelId":"c1",
            "reason":"read","maxRead":"15","watchId":"1"})
    ));
    let reads: Vec<_> = q
        .lock()
        .items
        .iter()
        .filter(|(_, v)| v["reason"] == "read")
        .map(|(_, v)| v["maxRead"].clone())
        .collect();
    assert_eq!(reads, vec![json!("15")]);

    // Reactions keep the highest version per message, and never merge
    // across messages or with message notices.
    let reaction = |message: &str, version: &str| {
        json!({"ev":"groups.changed","groupId":"g1","channelId":"c1","reason":"reaction",
            "messageId":message,"version":version,"watchId":"1"})
    };
    for (message, version) in [
        ("m1", "3"),
        ("m2", "1"),
        ("m1", "2"),
        ("m1", "7"),
        ("m2", "4"),
    ] {
        assert!(q.push(1, reaction(message, version)));
    }
    let told: Vec<_> = q
        .lock()
        .items
        .iter()
        .filter(|(_, v)| v["reason"] == "reaction")
        .map(|(_, v)| (v["messageId"].clone(), v["version"].clone()))
        .collect();
    assert_eq!(
        told,
        vec![(json!("m1"), json!("7")), (json!("m2"), json!("4"))]
    );
    assert_eq!(q.lock().items[0].1["head"], "500");
    q.lock().items.retain(|(_, v)| v["reason"] != "reaction");

    // Floor reset drops stale queued messages <= floor and keeps highest floor.
    assert!(q.push(
        1,
        json!({"ev":"groups.changed","groupId":"g1","channelId":"c1",
            "reason":"reset","cause":"floor","floor":"600","watchId":"1"})
    ));
    assert!(q.lock().items.iter().all(|(_, v)| v["reason"] != "message"));

    // Revision coalesces net channelsAdded / channelsRemoved accurately.
    assert!(q.push(
        1,
        json!({"ev":"groups.changed","groupId":"g1","reason":"revision","revision":"2",
            "channelsAdded":["a","b"],"channelsRemoved":["c"],"watchId":"1"})
    ));
    assert!(q.push(
        1,
        json!({"ev":"groups.changed","groupId":"g1","reason":"revision","revision":"3",
            "channelsAdded":["c","d"],"channelsRemoved":["b"],"watchId":"1"})
    ));
    let rev = q
        .lock()
        .items
        .iter()
        .find(|(_, v)| v["reason"] == "revision")
        .unwrap()
        .1
        .clone();
    assert_eq!(rev["revision"], "3");
    assert_eq!(rev["channelsAdded"], json!(["a", "c", "d"]));
    assert_eq!(rev["channelsRemoved"], json!(["b"]));

    // Mention floods past QUEUED also collapse to the single newest head.
    for seq in 601..=950u64 {
        assert!(q.push(
            1,
            json!({"ev":"groups.changed","groupId":"g1","channelId":"c2",
                "reason":"message","head":seq.to_string(),"mentions":["b1"],
                "messageId":format!("m{seq}"),"watchId":"1"})
        ));
    }
    let c2_msgs: Vec<_> = q
        .lock()
        .items
        .iter()
        .filter(|(_, v)| v["reason"] == "message" && v["channelId"] == "c2")
        .map(|(_, v)| v["head"].clone())
        .collect();
    assert_eq!(c2_msgs, vec![json!("950")]);

    // More than 8 simultaneous watches live in one Queue with independent lifecycles.
    for id in 2..=12u64 {
        q.open(id, &format!("g{id}"));
    }
    assert_eq!(q.lock().live.len(), 12);
    assert_eq!(q.unwatch("g12"), vec![12]);
    assert_eq!(q.lock().live.len(), 11);
}
