//! Fixed public examples only. No external keys, codes, clock or entropy.
use super::*;
use data_encoding::HEXLOWER;

const CONTEXT: &str = include_str!("../../../../../spec/vectors/creator-context-v1.tsv");
const EXCHANGE: &str = include_str!("../../../../../spec/vectors/creator-exchange-v1.tsv");

fn synthetic_exchange() -> String {
    let signing = synthetic(1);
    let device = synthetic(2);
    let (mut server, code) = issue(&signing);
    let client = Client::new(binding(&signing), &device, CLAIM, &mut Draw(32)).unwrap();
    let hello = server
        .challenge(CHANNEL, client.nonce, NOW, &mut Draw(64))
        .unwrap();
    let signed_hello = hello.0.clone();
    let (waiting, begin) = client.start(hello, code, NOW, &mut Draw(96)).unwrap();

    let mut context = CONTEXT.lines();
    let hello_record = SignedEnvelope::decode(&signed_hello).unwrap().record;
    let server_key = signing.public_key();
    let server_id = server_key.fingerprint();
    let device_key = device.public_key();
    let inputs: [(&str, &[u8]); 8] = [
        ("server_key", server_key.as_bytes()),
        ("server_id", &server_id),
        ("device_key", device_key.as_bytes()),
        ("claim", &CLAIM),
        ("client_nonce", &waiting.challenge.client),
        ("challenge_nonce", &waiting.challenge.nonce),
        ("ci", &waiting.ci),
        ("hello_record", &hello_record),
    ];
    for (name, value) in inputs {
        let row = context.next().unwrap();
        let (label, expected) = row.split_once('\t').unwrap();
        assert_eq!(name, label);
        assert!(
            HEXLOWER.encode(value) == expected,
            "context mismatch: {name}"
        );
    }
    assert!(context.next().is_none());

    let begin_body = begin.0.clone();
    let reply = server.respond(CHANNEL, begin, NOW, &mut Draw(128)).unwrap();
    let reply_body = reply.0.clone();
    let transcript = Transcript {
        ci: waiting.ci.clone(),
        nonce: waiting.challenge.nonce,
        a: waiting.a.clone(),
        b: fields(&reply_body).unwrap().bytes(1).unwrap(),
    };
    assert_eq!(
        format!("{server:?}{waiting:?}{reply:?}"),
        "[redacted]".repeat(3)
    );
    let finish = waiting.finish(reply, NOW).unwrap();
    let finish_body = finish.0.clone();
    let verified = server.finish(CHANNEL, finish, NOW).unwrap();
    assert_eq!(verified.device, device.public_key());
    assert_eq!(verified.claim, CLAIM);
    let mut f = fields(&finish_body).unwrap();
    let c = f.bytes(1).unwrap();
    let proof = f.bytes(2).unwrap();
    let hash = transcript.digest(&c);
    let record = SignedEnvelope::decode(&proof).unwrap().record;

    let mut output = String::new();
    let rows: [(&str, &[u8]); 11] = [
        ("hello", &signed_hello),
        ("ci", &transcript.ci),
        ("A", &transcript.a),
        ("begin", &begin_body),
        ("B", &transcript.b),
        ("reply", &reply_body),
        ("C", &c),
        ("transcript_sha256", &hash),
        ("proof_record", &record),
        ("proof", &proof),
        ("finish", &finish_body),
    ];
    for (label, bytes) in rows {
        output.push_str(label);
        output.push('\t');
        HEXLOWER.encode_append(bytes, &mut output);
        output.push('\n');
    }
    output
}

#[test]
fn public_vector() {
    let vector = synthetic_exchange();
    assert!(
        vector == synthetic_exchange(),
        "non-deterministic creator fixture"
    );
    assert!(
        vector.lines().eq(EXCHANGE.lines()),
        "creator exchange differs from the published example"
    );
    // The harness captures these synthetic wire bytes by default.
    for row in vector.lines() {
        println!("creator-v1\t{row}");
    }
}
