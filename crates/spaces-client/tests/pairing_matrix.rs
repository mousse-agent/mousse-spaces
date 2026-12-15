use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use spaces_client::{
    locator::{
        Action, AddressPolicy, Connection,
        Context::{AllowLoopbackSetup, Remote},
        Destination, Error,
        Format::{AppUri, Paste},
        Locator, Origin, Trust, MAX_INPUT,
    },
    preview_locator,
};

const NOW: u64 = 1_700_000_000_000;
const VECTORS: &str = include_str!("../../../spec/vectors/locators.tsv");
const INVALID: &str = include_str!("../../../spec/vectors/invalid-locators.tsv");

fn connection(origin: &str, trust: Trust) -> Connection {
    Connection {
        origin: origin.parse().unwrap(),
        fingerprint: [0x44; 32],
        trust,
    }
}

fn join(destination: Destination, expires: u64) -> Locator {
    Locator::Join {
        destination,
        group: [0x11; 16],
        invite: [0x22; 16],
        expires,
    }
}

fn fixture(case: &str) -> Locator {
    match case {
        "setup" => Locator::Setup(connection("https://team.example:8443", Trust::Ca)),
        "local" => Locator::Setup(connection(
            "https://127.0.0.1:8443",
            Trust::Pinned([0x55; 32]),
        )),
        "standalone" => join(
            Destination::Standalone(connection(
                "https://192.168.1.10",
                Trust::Pinned([0x55; 32]),
            )),
            NOW + 3_600_000,
        ),
        "managed" => join(Destination::Managed, NOW + 3_600_000),
        "device" => Locator::AddDevice {
            connection: connection("https://[fd00::5]:8443", Trust::Ca),
            group: [0x11; 16],
            request: [0x33; 16],
            expires: NOW + 300_000,
        },
        _ => panic!("unknown vector"),
    }
}

#[test]
fn canonical_vectors_round_trip_both_forms() {
    assert_eq!(VECTORS.lines().skip(1).count(), 5);
    for row in VECTORS.lines().skip(1) {
        let mut cols = row.split('\t');
        let case = cols.next().unwrap();
        let expected = fixture(case);
        let context = if case == "local" {
            AllowLoopbackSetup
        } else {
            Remote
        };
        let cbor = HEXLOWER.decode(cols.next().unwrap().as_bytes()).unwrap();
        let paste = cols.next().unwrap();
        let uri = cols.next().unwrap();
        assert!(cols.next().is_none());
        assert_eq!(BASE64URL_NOPAD.encode(&cbor), &paste[5..]);
        for (format, input) in [(Paste, paste), (AppUri, uri)] {
            assert_eq!(
                Locator::parse(input, NOW, context).unwrap(),
                expected,
                "{case}"
            );
            let encoded = expected.encode(format, NOW, context).unwrap();
            assert!(encoded.as_str() == input, "{case}");
            let preview = expected.preview(NOW, context).unwrap();
            assert_eq!(preview.action, expected.action());
            let debug = format!("{expected:?} {encoded:?} {preview:?}");
            assert!(
                !debug.contains(paste) && !debug.contains("https://") && !debug.contains("invite")
            );
        }
    }
}

#[test]
fn reject_bad_schema_version_purpose_trust_and_time() {
    assert_eq!(INVALID.lines().skip(1).count(), 30);
    for row in INVALID.lines().skip(1) {
        let mut cols = row.split('\t');
        let case = cols.next().unwrap();
        let code = cols.next().unwrap();
        let paste = cols.next().unwrap();
        let error = Locator::parse(paste, NOW, AllowLoopbackSetup).unwrap_err();
        assert_eq!(error.to_string(), code, "{case}");
        assert!(!format!("{error:?}").contains(paste));
    }
}

#[test]
fn strict_transport_spelling_and_bound() {
    let encoded = fixture("setup").encode(Paste, NOW, Remote).unwrap();
    let paste = encoded.as_str();
    let raw = &paste[5..];
    // The setup fixture ends in g with four unused bits. h changes only padding bits.
    let partial = paste.strip_suffix('g').unwrap();
    for invalid in [
        format!("{partial}h"),
        format!("{paste}="),
        format!("{paste}\n"),
        format!(" {paste}"),
        format!("msj2_{raw}"),
        format!("msc2_{paste}"),
        format!("mousse://spaces/device#{paste}"),
        format!("mousse://spaces/connect?x=1#{paste}"),
        format!("mousse://spaces/connect/#{paste}"),
        format!("mousse://spaces/connect#{paste}#x"),
        format!("mousse://spaces/connect#msc2_%70{}", &raw[1..]),
        "mousse-join.v1_example".into(),
        "mousse://join#legacy".into(),
        "msj1_AQ".into(),
        "msc2_A".into(),
        "msc2_+/".into(),
        "msc2_".into(),
        raw.into(),
        String::new(),
        "x".repeat(MAX_INPUT + 1),
    ] {
        assert!(Locator::parse(&invalid, NOW, Remote).is_err());
    }
}

#[test]
fn time_limits_apply_to_export_import_and_preview() {
    for (locator, ttl) in [
        (fixture("device"), 300_000),
        (join(Destination::Managed, NOW + 86_400_000), 86_400_000),
    ] {
        let link = locator.encode(Paste, NOW, Remote).unwrap();
        assert!(Locator::parse(link.as_str(), NOW - 1, Remote).is_err());
        assert!(Locator::parse(link.as_str(), NOW + ttl - 1, Remote).is_ok());
        assert_eq!(
            Locator::parse(link.as_str(), NOW + ttl, Remote),
            Err(Error::Expired)
        );
        assert_eq!(
            locator.encode(AppUri, NOW + ttl, Remote).unwrap_err(),
            Error::Expired
        );
        assert_eq!(
            locator.preview(NOW + ttl, Remote).unwrap_err(),
            Error::Expired
        );
    }
    assert!(join(Destination::Managed, u64::MAX)
        .encode(Paste, NOW, Remote)
        .is_err());
    assert!(fixture("setup").encode(Paste, u64::MAX, Remote).is_err());
}

#[test]
fn client_preview_is_local_and_action_specific() {
    let time = spaces_client::now().unwrap();
    let setup = fixture("setup").encode(AppUri, time, Remote).unwrap();
    let preview = preview_locator(setup.as_str(), Remote).unwrap();
    assert_eq!(preview.action, Action::Setup);
    let Destination::Standalone(server) = preview.destination else {
        panic!("expected a server")
    };
    assert_eq!(server.origin.host(), "team.example");
    assert_eq!(server.origin.port(), 8443);
    assert_eq!(server.origin.policy(), AddressPolicy::Resolve);
    let managed = join(Destination::Managed, time + 60_000)
        .encode(Paste, time, Remote)
        .unwrap();
    let preview = preview_locator(managed.as_str(), Remote).unwrap();
    assert_eq!(preview.action, Action::Join);
    assert_eq!(preview.destination, Destination::Managed);
    let device = Locator::AddDevice {
        connection: connection("https://[fd00::5]", Trust::Ca),
        group: [1; 16],
        request: [2; 16],
        expires: time + 60_000,
    }
    .encode(Paste, time, Remote)
    .unwrap();
    let preview = preview_locator(device.as_str(), Remote).unwrap();
    assert_eq!(preview.action, Action::AddDevice);
    let Destination::Standalone(server) = preview.destination else {
        panic!("expected a server")
    };
    assert_eq!(server.origin.host(), "[fd00::5]");
    assert_eq!(server.origin.port(), 443);
    assert_eq!(server.origin.policy(), AddressPolicy::ConfirmPrivate);
}

#[test]
fn reject_ambiguous_origins_before_resolution() {
    for url in [
        "http://team.example",
        "https://team.example/",
        "https://team.example:443",
        "https://team.example:00",
        "https://team.example:08443",
        "https://team.example:65536",
        "https://team.example:+80",
        "https://team.example?x",
        "https://team.example#x",
        "https://user@team.example",
        "https://a:b@team.example",
        "https://*.example",
        "https://team.example.",
        "https://Team.example",
        "https://team..example",
        "https://%31.example",
        "https://téam.example",
        "https://xn--abc.example",
        "https://metadata.google.internal",
        "https://metadata.goog",
        "https://instance-data.ec2.internal",
        "https://metadata.azure.internal",
        "https://localhost",
        "https://a.localhost",
        "https://127.1",
        "https://0177.0.0.1",
        "https://2130706433",
        "https://0x7f000001",
        "https://[::1%25eth0]",
        "https://[0:0:0:0:0:0:0:1]",
        "https://::1",
    ] {
        assert_eq!(url.parse::<Origin>(), Err(Error::Destination));
    }
}

#[test]
fn apply_the_same_exclusions_to_literals_and_dns_answers() {
    let dns: Origin = "https://team.example".parse().unwrap();
    for ip in [
        "0.0.0.0",
        "224.1.2.3",
        "255.255.255.255",
        "169.254.169.254",
        "100.100.100.200",
        "168.63.129.16",
        "::",
        "ff02::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "fd00:ec2::254",
        "fd20:ce::254",
    ] {
        let address = ip.parse::<std::net::IpAddr>().unwrap();
        let literal = if address.is_ipv6() {
            format!("https://[{ip}]")
        } else {
            format!("https://{ip}")
        };
        assert!(literal.parse::<Origin>().is_err());
        assert_eq!(dns.check_resolved(address), Err(Error::Destination));
    }
    for ip in [
        "10.1.2.3",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "fd01::2",
    ] {
        assert_eq!(
            dns.check_resolved(ip.parse().unwrap()),
            Ok(AddressPolicy::ConfirmPrivate)
        );
    }
    assert_eq!(
        dns.check_resolved("127.0.0.1".parse().unwrap()),
        Err(Error::Destination)
    );
    let lan: Origin = "https://10.1.2.3".parse().unwrap();
    assert!(lan.check_resolved("10.1.2.4".parse().unwrap()).is_err());
    assert_eq!(
        lan.check_resolved("10.1.2.3".parse().unwrap()),
        Ok(AddressPolicy::ConfirmPrivate)
    );
}

#[test]
fn loopback_is_opt_in_and_setup_only() {
    for host in ["https://127.0.0.1:8443", "https://[::1]"] {
        let server = connection(host, Trust::Ca);
        let setup = Locator::Setup(server.clone());
        assert!(setup.encode(Paste, NOW, Remote).is_err());
        let link = setup.encode(Paste, NOW, AllowLoopbackSetup).unwrap();
        assert_eq!(
            preview_locator(link.as_str(), Remote),
            Err(Error::Destination)
        );
        assert!(preview_locator(link.as_str(), AllowLoopbackSetup).is_ok());
        let invite = join(Destination::Standalone(server), NOW + 1);
        assert_eq!(
            invite.encode(Paste, NOW, AllowLoopbackSetup).unwrap_err(),
            Error::Destination
        );
    }
}

#[test]
fn reject_placeholder_fields_on_export() {
    let mut server = connection("https://team.example", Trust::Pinned([0; 32]));
    assert!(Locator::Setup(server.clone())
        .encode(Paste, NOW, Remote)
        .is_err());
    server.trust = Trust::Ca;
    server.fingerprint = [0; 32];
    assert!(Locator::Setup(server).encode(Paste, NOW, Remote).is_err());
    let empty = Locator::Join {
        destination: Destination::Managed,
        group: [0; 16],
        invite: [1; 16],
        expires: NOW + 1,
    };
    assert!(empty.encode(Paste, NOW, Remote).is_err());
}

#[test]
fn preview_keeps_the_claimed_binding_distinct_from_local_trust() {
    let original = connection("https://team.example", Trust::Pinned([1; 32]));
    for changed in [
        Connection {
            origin: "https://team.example:8443".parse().unwrap(),
            ..original.clone()
        },
        Connection {
            fingerprint: [2; 32],
            ..original.clone()
        },
        Connection {
            trust: Trust::Pinned([3; 32]),
            ..original.clone()
        },
        Connection {
            trust: Trust::Ca,
            ..original.clone()
        },
    ] {
        let link = Locator::Setup(changed.clone())
            .encode(Paste, NOW, Remote)
            .unwrap();
        let preview = preview_locator(link.as_str(), Remote).unwrap();
        assert_ne!(
            preview.destination,
            Destination::Standalone(original.clone())
        );
        assert_eq!(preview.destination, Destination::Standalone(changed));
    }
}
