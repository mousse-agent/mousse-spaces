//! Launch of the private gate from the environment. Off by default.
//!
//! On only when `MOUSSE_SPACES_PRIVATE=1` **and** every keeper and witness
//! setting below is present and valid. Anything missing or invalid logs one
//! line naming the setting (never its value) and leaves the gate off: no
//! gate is installed, so nothing is ever partly on.
//!
//! The server's signing key authenticates the server to the keeper and
//! witness and signs every append and send as the log's writer; the gate
//! names this server as `me` by that key's fingerprint.
//!
//! Each Group is configured lazily, on its first private request, from its
//! verified genesis ([`crate::genesis::access_state`]) and nothing else, and
//! its gate is started then. A Group without one stays `not_configured`, so
//! its private requests are denied.
//!
//! The remotes block on their own runtime: [`ensure`] runs on a store
//! thread, never inside an async task.

use crate::gate::{self, PrivateGate};
use groups_log::fold::AccessState;
use groups_log::gate::Closed;
use groups_log::net::{Endpoint, Genesis, RemoteKeeper, RemoteWitness};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use spaces_core::wire::genesis::GenesisRecord;
use spaces_core::Id;
use spaces_store::Service;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const PRIVATE: &str = "MOUSSE_SPACES_PRIVATE";
/// `[address, public key, SPKI pin, CA certificate file]` of the keeper.
pub const KEEPER: [&str; 4] = [
    "MOUSSE_SPACES_KEEPER_ADDR",
    "MOUSSE_SPACES_KEEPER_KEY",
    "MOUSSE_SPACES_KEEPER_PIN",
    "MOUSSE_SPACES_KEEPER_CA",
];
/// The same for the witness.
pub const WITNESS: [&str; 4] = [
    "MOUSSE_SPACES_WITNESS_ADDR",
    "MOUSSE_SPACES_WITNESS_KEY",
    "MOUSSE_SPACES_WITNESS_PIN",
    "MOUSSE_SPACES_WITNESS_CA",
];

/// How long a Group whose gate did not open waits before it is started again.
const RETRY: Duration = Duration::from_secs(30);
/// Largest CA certificate file read.
const CA_LIMIT: u64 = 65_536;

#[derive(Clone, Debug)]
struct Remote {
    endpoint: Endpoint,
    key: PublicKey,
}

/// Why the gate stays off: the setting, and what is wrong with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Off(&'static str, &'static str);

enum Started {
    Open,
    /// Another writer took over: never started again.
    Fenced,
    Closed(Instant),
}

fn started(result: Result<(), Closed>) -> Started {
    match result {
        Ok(()) => Started::Open,
        Err(Closed::Fenced) => Started::Fenced,
        Err(_) => Started::Closed(Instant::now()),
    }
}

struct Launch {
    keeper: Remote,
    witness: Remote,
    signing: SoftwareKey,
    groups: Mutex<HashMap<Id, Started>>,
}

static LAUNCH: OnceLock<Launch> = OnceLock::new();

/// `HOST:PORT`, with an IPv6 address in brackets.
fn address(raw: &str) -> Option<(String, u16)> {
    let (host, port) = raw.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    let host = match host.strip_prefix('[') {
        Some(inner) => inner.strip_suffix(']')?,
        None if host.contains(':') => return None,
        None => host,
    };
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

fn remote(env: &dyn Fn(&str) -> Option<String>, names: [&'static str; 4]) -> Result<Remote, Off> {
    let [addr, key, pin, ca] = names;
    let value = |name: &'static str| {
        env(name)
            .filter(|v| !v.trim().is_empty())
            .ok_or(Off(name, "is missing"))
    };
    let (raw_addr, raw_key, raw_pin, raw_ca) = (value(addr)?, value(key)?, value(pin)?, value(ca)?);
    let (host, port) = address(raw_addr.trim()).ok_or(Off(addr, "is invalid"))?;
    let mut sec1 = [0; 65];
    hex::decode_to_slice(raw_key.trim(), &mut sec1).map_err(|_| Off(key, "is invalid"))?;
    let public = PublicKey::from_sec1(&sec1).map_err(|_| Off(key, "is invalid"))?;
    let mut spki = [0; 32];
    hex::decode_to_slice(raw_pin.trim(), &mut spki).map_err(|_| Off(pin, "is invalid"))?;
    let file = std::path::Path::new(raw_ca.trim());
    let size = std::fs::metadata(file)
        .map_err(|_| Off(ca, "can't be read"))?
        .len();
    if size == 0 || size > CA_LIMIT {
        return Err(Off(ca, "is invalid"));
    }
    let der = std::fs::read(file).map_err(|_| Off(ca, "can't be read"))?;
    Ok(Remote {
        endpoint: Endpoint {
            host,
            port,
            ca: der,
            spki,
        },
        key: public,
    })
}

/// The keeper and witness, when the gate is asked for and fully set up.
fn configured(
    env: &dyn Fn(&str) -> Option<String>,
    server: &PublicKey,
) -> Result<Option<(Remote, Remote)>, Off> {
    if env(PRIVATE).as_deref() != Some("1") {
        return Ok(None);
    }
    let keeper = remote(env, KEEPER)?;
    let witness = remote(env, WITNESS)?;
    // A witness under the keeper's key is no independent witness.
    if witness.key == keeper.key {
        return Err(Off(WITNESS[1], "equals the keeper key"));
    }
    if keeper.key == *server {
        return Err(Off(KEEPER[1], "is the server's own key"));
    }
    if witness.key == *server {
        return Err(Off(WITNESS[1], "is the server's own key"));
    }
    Ok(Some((keeper, witness)))
}

/// Install the private gate if the environment asks for it and sets it up
/// fully; otherwise leave it off. Call once at startup, before serving.
/// Returns whether the gate was installed.
pub fn launch(signing: &SoftwareKey) -> bool {
    let env = |name: &str| std::env::var(name).ok();
    let (keeper, witness) = match configured(&env, &signing.public_key()) {
        Ok(Some(remotes)) => remotes,
        Ok(None) => return false,
        Err(Off(name, why)) => {
            eprintln!("Private conversations off: {name} {why}.");
            return false;
        }
    };
    let me = signing.public_key().fingerprint();
    if gate::install(PrivateGate::new(me)).is_err() {
        eprintln!("Private conversations off: a gate is already installed.");
        return false;
    }
    let launched = LAUNCH.set(Launch {
        keeper,
        witness,
        signing: signing.clone(),
        groups: Mutex::new(HashMap::new()),
    });
    if launched.is_err() {
        // The installed gate has no Group: every one stays not_configured.
        eprintln!("Private conversations off: already launched.");
        return false;
    }
    eprintln!("Private gate installed; each Group opens on its verified genesis.");
    true
}

/// The gate's starting state and the keeper's genesis for `group`, both
/// from its one verified genesis, or `None`.
fn verified(store: &Service, group: Id) -> Option<(AccessState, Genesis)> {
    let state = crate::genesis::access_state(store, group)?;
    let stored = store.genesis(group).ok()??;
    let record = GenesisRecord::verify_stored(&stored.signed).ok()?;
    let genesis = Genesis {
        group,
        owner: record.owner_device,
        owner_stay: record.owner_stay,
        writer: record.writer,
    };
    // The keeper opens its log from exactly the state the gate starts from.
    let same = AccessState::genesis(group, &genesis.owner, genesis.owner_stay, genesis.writer);
    (same == state).then_some((state, genesis))
}

/// Before `group`'s first private request: configure its gate from its
/// verified genesis and start it. A Group without one is left
/// not_configured and looked at again on its next request. A gate that
/// didn't open is started again after [`RETRY`]; a fenced one never.
pub(crate) fn ensure(store: &Service, group: Id) {
    let Some(launch) = LAUNCH.get() else {
        return;
    };
    let mut groups = launch.groups.lock().unwrap_or_else(|e| e.into_inner());
    match groups.get(&group) {
        Some(Started::Open | Started::Fenced) => return,
        Some(Started::Closed(at)) => {
            if at.elapsed() >= RETRY {
                groups.insert(group, started(gate::start(group)));
            }
            return;
        }
        None => {}
    }
    let Some((state, genesis)) = verified(store, group) else {
        return;
    };
    let keeper = RemoteKeeper::new(
        launch.keeper.endpoint.clone(),
        launch.keeper.key,
        launch.signing.clone(),
        launch.signing.clone(),
        genesis,
    );
    let witness = RemoteWitness::new(
        launch.witness.endpoint.clone(),
        launch.witness.key,
        launch.keeper.key,
        launch.signing.clone(),
        genesis,
    );
    let (Ok(keeper), Ok(witness)) = (keeper, witness) else {
        return;
    };
    if gate::configure(
        state,
        launch.keeper.key,
        Box::new(keeper),
        Box::new(witness),
    )
    .is_err()
    {
        return;
    }
    groups.insert(group, started(gate::start(group)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn full(ca: &str) -> BTreeMap<&'static str, String> {
        let mut env = BTreeMap::new();
        env.insert(PRIVATE, "1".to_owned());
        for (names, n, port) in [(KEEPER, 10, 7443), (WITNESS, 20, 8443)] {
            env.insert(names[0], format!("keeper.example:{port}"));
            env.insert(names[1], hex::encode(key(n).public_key().as_bytes()));
            env.insert(names[2], hex::encode([n; 32]));
            env.insert(names[3], ca.to_owned());
        }
        env
    }

    fn run(env: &BTreeMap<&'static str, String>) -> Result<Option<(Remote, Remote)>, Off> {
        configured(&|name| env.get(name).cloned(), &key(1).public_key())
    }

    fn ca() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.der");
        std::fs::write(&path, [0x30, 0x00]).unwrap();
        let path = path.to_str().unwrap().to_owned();
        (dir, path)
    }

    #[test]
    fn off_unless_asked_for() {
        let (_dir, ca) = ca();
        let mut env = full(&ca);
        env.remove(PRIVATE);
        assert!(matches!(run(&env), Ok(None)));
        env.insert(PRIVATE, "true".to_owned());
        assert!(matches!(run(&env), Ok(None)));
    }

    #[test]
    fn on_only_with_every_setting() {
        let (_dir, ca) = ca();
        let (keeper, witness) = run(&full(&ca)).unwrap().unwrap();
        assert_eq!(keeper.key, key(10).public_key());
        assert_eq!(keeper.endpoint.port, 7443);
        assert_eq!(keeper.endpoint.spki, [10; 32]);
        assert_eq!(witness.key, key(20).public_key());
        for name in KEEPER.into_iter().chain(WITNESS) {
            let mut env = full(&ca);
            env.remove(name);
            assert_eq!(run(&env).err(), Some(Off(name, "is missing")), "{name}");
            env.insert(name, " ".to_owned());
            assert_eq!(run(&env).err(), Some(Off(name, "is missing")), "{name}");
        }
    }

    #[test]
    fn an_invalid_setting_is_named() {
        let (_dir, ca) = ca();
        for (name, bad) in [
            (KEEPER[0], "no-port"),
            (KEEPER[0], "host:0"),
            (KEEPER[0], "::1:443"),
            (KEEPER[1], "abcd"),
            (KEEPER[1], &"00".repeat(65)),
            (WITNESS[2], "zz"),
            (WITNESS[2], &"00".repeat(31)),
        ] {
            let mut env = full(&ca);
            env.insert(name, bad.to_owned());
            assert_eq!(
                run(&env).err(),
                Some(Off(name, "is invalid")),
                "{name}={bad}"
            );
        }
        let mut env = full(&ca);
        env.insert(WITNESS[3], format!("{ca}.missing"));
        assert_eq!(run(&env).err(), Some(Off(WITNESS[3], "can't be read")));
    }

    #[test]
    fn a_witness_under_the_keepers_or_servers_key_is_refused() {
        let (_dir, ca) = ca();
        let mut env = full(&ca);
        env.insert(WITNESS[1], env[KEEPER[1]].clone());
        assert_eq!(
            run(&env).err(),
            Some(Off(WITNESS[1], "equals the keeper key"))
        );
        let server = hex::encode(key(1).public_key().as_bytes());
        let mut env = full(&ca);
        env.insert(KEEPER[1], server.clone());
        assert_eq!(
            run(&env).err(),
            Some(Off(KEEPER[1], "is the server's own key"))
        );
        let mut env = full(&ca);
        env.insert(WITNESS[1], server);
        assert_eq!(
            run(&env).err(),
            Some(Off(WITNESS[1], "is the server's own key"))
        );
    }

    #[test]
    fn addresses_take_names_and_bracketed_ipv6() {
        assert_eq!(address("k.example:443"), Some(("k.example".into(), 443)));
        assert_eq!(address("10.0.0.2:9"), Some(("10.0.0.2".into(), 9)));
        assert_eq!(address("[::1]:443"), Some(("::1".into(), 443)));
        assert_eq!(address("[::1:443"), None);
        assert_eq!(address(":443"), None);
    }
}
