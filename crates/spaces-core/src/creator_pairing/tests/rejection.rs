use super::*;

#[test]
fn require_matching_setup_identity_origin_and_pin() {
    let signing = synthetic(1);
    let device = synthetic(2);
    let selected = binding(&signing);
    let trusted = selected.connection.clone();
    let check =
        |locator, server| Binding::checked(&locator, &trusted, server, Context::Remote, NOW);
    assert!(check(Locator::Setup(trusted.clone()), device.public_key()).is_err());
    assert!(check(
        Locator::Setup(Connection {
            origin: "https://other.example".parse().unwrap(),
            ..trusted.clone()
        }),
        selected.server
    )
    .is_err());
    let pinned = Connection {
        trust: Trust::Pinned([1; 32]),
        ..trusted.clone()
    };
    let changed = Connection {
        trust: Trust::Pinned([2; 32]),
        ..trusted.clone()
    };
    assert!(Binding::checked(
        &Locator::Setup(changed),
        &pinned,
        selected.server,
        Context::Remote,
        NOW
    )
    .is_err());
    let join = Locator::Join {
        destination: Destination::Standalone(trusted.clone()),
        group: [1; 16],
        invite: [2; 16],
        expires: NOW + 1,
    };
    assert!(check(join, selected.server).is_err());
    assert!(Client::new(selected.clone(), &signing, CLAIM, &mut Draw(1)).is_err());
    assert!(Client::new(selected, &device, [0; 16], &mut Draw(1)).is_err());
}

#[test]
fn check_signed_hello_before_starting() {
    let signing = synthetic(1);
    let device = synthetic(2);
    let client = || Client::new(binding(&signing), &device, CLAIM, &mut Draw(32)).unwrap();
    let challenge = Challenge {
        client: client().nonce,
        nonce: [5; 32],
        expires: NOW + 60_000,
    };
    let hello = challenge.signed(&signing);
    let (_, code) = issue(&signing);
    for (raw, time) in [
        (challenge.signed(&synthetic(3)), NOW),
        // A client clock more than 30 seconds behind the server's.
        (hello.clone(), NOW - 30_001),
        (hello, NOW + 60_000),
        (
            Challenge {
                client: [9; 32],
                ..challenge
            }
            .signed(&signing),
            NOW,
        ),
    ] {
        assert!(client()
            .start(Hello(raw), code.clone(), time, &mut Draw(96))
            .is_err());
    }
}

#[test]
fn wrong_secret_or_origin_fails_server_confirmation() {
    let signing = synthetic(1);
    let device = synthetic(2);
    for wrong_secret in [true, false] {
        let (mut server, code) = issue(&signing);
        let mut selected = binding(&signing);
        let entered = if wrong_secret {
            let mut draw = std::array::from_fn(|i| i as u8);
            draw[11] ^= 1;
            let wrong = DirectCode::from_draw(&draw);
            assert_eq!(code.lookup(), wrong.lookup());
            wrong
        } else {
            selected.connection.origin = "https://other.example".parse().unwrap();
            code
        };
        let client = Client::new(selected, &device, CLAIM, &mut Draw(32)).unwrap();
        let hello = server
            .challenge(CHANNEL, client.nonce, NOW, &mut Draw(64))
            .unwrap();
        let (waiting, begin) = client.start(hello, entered, NOW, &mut Draw(96)).unwrap();
        let reply = server.respond(CHANNEL, begin, NOW, &mut Draw(128)).unwrap();
        assert_eq!(waiting.finish(reply, NOW).unwrap_err(), Failed);
    }
}

#[test]
fn malformed_or_misdirected_begin_consumes_the_attempt() {
    let signing = synthetic(1);
    let device = synthetic(2);
    let (mut server, code) = issue(&signing);
    for (i, (lookup, purpose)) in [
        ("0123", "join"),
        ("1234", PURPOSE),
        ("O123", PURPOSE),
        ("0123", PURPOSE),
    ]
    .into_iter()
    .enumerate()
    {
        let client = Client::new(binding(&signing), &device, CLAIM, &mut Draw(32)).unwrap();
        let hello = server
            .challenge(CHANNEL, client.nonce, NOW, &mut Draw(64 + i as u8))
            .unwrap();
        let (waiting, valid) = client
            .start(hello, code.clone(), NOW, &mut Draw(96))
            .unwrap();
        let mut a = waiting.a;
        if i == 3 {
            // Non-empty associated data is forbidden even with valid CPace framing.
            a[33] = 1;
            a.push(0);
        }
        let bad = Begin(pack(vec![
            (1, text(lookup)),
            (2, text(purpose)),
            (3, key(device.public_key())),
            (4, bytes(&a)),
        ]));
        assert_eq!(
            server
                .respond(CHANNEL, bad, NOW, &mut Draw(128))
                .unwrap_err(),
            Failed
        );
        assert!(server.respond(CHANNEL, valid, NOW, &mut Draw(128)).is_err());
    }
    assert!(fields(&[0; LIMIT + 1]).is_err());
}

#[test]
fn finish_checks_both_confirmation_and_exact_device_proof() {
    let signing = synthetic(1);
    let device = synthetic(2);
    let attempt = || {
        let (mut server, code) = issue(&signing);
        let (waiting, begin) = start(&mut server, &signing, &device, code);
        let reply = server.respond(CHANNEL, begin, NOW, &mut Draw(128)).unwrap();
        let transcript = Transcript {
            ci: waiting.ci.clone(),
            nonce: waiting.challenge.nonce,
            a: waiting.a.clone(),
            b: fields(&reply.0).unwrap().bytes(1).unwrap(),
        };
        (server, waiting.finish(reply, NOW).unwrap(), transcript)
    };
    let (_, good, transcript) = attempt();
    let mut f = fields(&good.0).unwrap();
    let c = f.bytes(1).unwrap();
    let proof = f.bytes(2).unwrap();
    let record = SignedEnvelope::decode(&proof).unwrap().record;
    let mut altered = record.clone();
    *altered.last_mut().unwrap() ^= 1;
    let mut bad_c = c.clone();
    bad_c[0] ^= 1;
    // The correct device signs the wrong confirmation. Only the CPace
    // responder check should rule out this otherwise consistent finish.
    let bad_confirmation = SignedEnvelope::sign(transcript.record(&bad_c, &CLAIM), &device);
    let finish = |tag: &[u8], signed: &[u8], id: Id| {
        Finish(pack(vec![
            (1, bytes(tag)),
            (2, bytes(signed)),
            (3, bytes(&id)),
        ]))
    };
    for invalid in [
        finish(&bad_c, &bad_confirmation.encode(), CLAIM),
        finish(&c, &proof, [1; 16]),
        finish(
            &c,
            &SignedEnvelope::sign(record, &synthetic(3)).encode(),
            CLAIM,
        ),
        finish(&c, &SignedEnvelope::sign(altered, &device).encode(), CLAIM),
    ] {
        let (mut server, original, _) = attempt();
        assert_eq!(server.finish(CHANNEL, invalid, NOW).unwrap_err(), Failed);
        assert!(server.finish(CHANNEL, original, NOW).is_err());
    }
    let (mut server, original, _) = attempt();
    assert!(server.finish(CHANNEL, original, NOW + 60_000).is_err());
}

#[test]
fn challenge_nonces_stay_used_for_the_lifetime_of_one_code() {
    let signing = synthetic(1);
    let (mut server, _) = issue(&signing);
    let client = [9; 32];

    server
        .challenge(CHANNEL, client, NOW, &mut Draw(64))
        .unwrap();
    server.cancel(CHANNEL, NOW).unwrap();
    assert_eq!(
        server
            .challenge(CHANNEL, client, NOW, &mut Draw(64))
            .unwrap_err(),
        Failed
    );

    server.challenge(OTHER, client, NOW, &mut Draw(65)).unwrap();
    let later = NOW + 60_000;
    server.tick(later).unwrap();
    // Changing channel, client nonce or time cannot reset the slot's history.
    for draw in [64, 65] {
        assert!(server
            .challenge(OTHER, [8; 32], later, &mut Draw(draw))
            .is_err());
    }

    // Rejected draws produced no hello. Exactly three fresh attempts remain.
    for draw in 66..=68 {
        server
            .challenge(CHANNEL, client, later, &mut Draw(draw))
            .unwrap();
        server.cancel(CHANNEL, later).unwrap();
    }
    assert!(server
        .challenge(CHANNEL, client, later, &mut Draw(69))
        .is_err());
}

#[test]
fn a_fresh_challenge_rejects_an_earlier_finish_even_for_the_same_claim() {
    let signing = synthetic(1);
    let device = synthetic(2);
    let (mut server, code) = issue(&signing);
    let (waiting, begin) = start(&mut server, &signing, &device, code.clone());
    let reply = server.respond(CHANNEL, begin, NOW, &mut Draw(128)).unwrap();
    let stale = waiting.finish(reply, NOW).unwrap();
    server.cancel(CHANNEL, NOW).unwrap();

    let client = Client::new(binding(&signing), &device, CLAIM, &mut Draw(32)).unwrap();
    let hello = server
        .challenge(OTHER, client.nonce, NOW, &mut Draw(65))
        .unwrap();
    let (_, begin) = client.start(hello, code, NOW, &mut Draw(96)).unwrap();
    server.respond(OTHER, begin, NOW, &mut Draw(128)).unwrap();
    assert_eq!(server.finish(OTHER, stale, NOW).unwrap_err(), Failed);
}
