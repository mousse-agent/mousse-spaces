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
//! verified genesis ([`crate::genesis::gate_genesis`], the same record and
//! checks on standalone and managed servers) and nothing else, and its gate
//! is started then. A Group without one stays `not_configured`, so its
//! private requests are denied. So does a Group whose owner named another
//! keeper or witness in its genesis than the ones configured here: the
//! server never opens a Group on a keeper its owner didn't sign for.
//!
//! No keeper or witness is asked while a lock shared by Groups is held: the
//! launch lock only records what each Group is doing, and the gate adds a
//! Group only after asking. A slow keeper for one Group delays no other.
//!
//! The remotes block on their own runtime: [`ensure`] runs on a store
//! thread, never inside an async task.

use crate::gate::{self, PrivateGate};
use crate::genesis::Verified;
use groups_log::gate::Closed;
use groups_log::keeper::Keeper;
use groups_log::net::{Endpoint, Genesis, RemoteKeeper, RemoteWitness};
use groups_log::witness::Witness;
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use spaces_core::wire::genesis::Keepers;
use spaces_core::Id;
use spaces_store::RemoteSession;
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

/// How long a Group waits before its gate is started again: one that did
/// not open, or one that opened, whose keeper may have confirmed changes
/// since that only a start catches up with.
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
    /// A request is asking the keeper and witness now; others don't wait.
    Opening,
    Open(Instant),
    /// Another writer took over: never started again.
    Fenced,
    Closed(Instant),
}

fn started(result: Result<(), Closed>, now: Instant) -> Started {
    match result {
        Ok(()) => Started::Open(now),
        Err(Closed::Fenced) => Started::Fenced,
        Err(_) => Started::Closed(now),
    }
}

type Groups = Mutex<HashMap<Id, Started>>;

struct Launch {
    keeper: Remote,
    witness: Remote,
    signing: SoftwareKey,
    groups: Groups,
}

/// A Group's keeper key, keeper and witness.
type Remotes = (PublicKey, Box<dyn Keeper + Send>, Box<dyn Witness + Send>);

impl Launch {
    /// The remotes of one Group, only when they are the keeper and witness
    /// its owner named. Nothing is dialed until they are asked.
    fn remotes(&self, genesis: &Genesis, named: &Keepers) -> Option<Remotes> {
        if !owner_named(&self.keeper, &self.witness, named) {
            return None;
        }
        let keeper = RemoteKeeper::new(
            self.keeper.endpoint.clone(),
            self.keeper.key,
            self.signing.clone(),
            self.signing.clone(),
            *genesis,
        )
        .ok()?;
        let witness = RemoteWitness::new(
            self.witness.endpoint.clone(),
            self.witness.key,
            self.keeper.key,
            self.signing.clone(),
            *genesis,
        )
        .ok()?;
        let keeper: Box<dyn Keeper + Send> = Box::new(keeper);
        let witness: Box<dyn Witness + Send> = Box::new(witness);
        Some((self.keeper.key, keeper, witness))
    }
}

/// Whether the configured keeper and witness are the ones the Group's owner
/// named in its genesis. Anything else is refused: closed.
fn owner_named(keeper: &Remote, witness: &Remote, named: &Keepers) -> bool {
    keeper.key == named.keeper && witness.key == named.witness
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

enum Step {
    Wait,
    Configure,
    Restart,
}

/// What to do for `group` at `now`, decided and marked under the launch
/// lock, which is let go before anyone is asked.
fn step(groups: &Groups, group: Id, now: Instant) -> Step {
    let mut groups = groups.lock().unwrap_or_else(|e| e.into_inner());
    let step = match groups.get(&group) {
        None => Step::Configure,
        Some(Started::Open(at) | Started::Closed(at))
            if now.saturating_duration_since(*at) >= RETRY =>
        {
            Step::Restart
        }
        Some(_) => Step::Wait,
    };
    if !matches!(step, Step::Wait) {
        groups.insert(group, Started::Opening);
    }
    step
}

/// Record how it went. `None`: the Group couldn't be configured (no verified
/// genesis), so it is looked at again on its next request.
fn settle(groups: &Groups, group: Id, result: Option<Result<(), Closed>>, now: Instant) {
    let mut groups = groups.lock().unwrap_or_else(|e| e.into_inner());
    match result {
        Some(result) => groups.insert(group, started(result, now)),
        None => groups.remove(&group),
    };
}

/// [`ensure`] against a given gate, launch record, clock, genesis and
/// remotes. `remotes` gives none for keepers the owner didn't name.
fn run(
    gate: &PrivateGate,
    groups: &Groups,
    group: Id,
    now: Instant,
    genesis: impl FnOnce() -> Option<Verified>,
    remotes: impl FnOnce(&Genesis, &Keepers) -> Option<Remotes>,
) {
    let result = match step(groups, group, now) {
        Step::Wait => return,
        Step::Restart => Some(gate.start(group)),
        Step::Configure => genesis().and_then(|(state, genesis, named)| {
            let (key, keeper, witness) = remotes(&genesis, &named)?;
            Some(gate.open_new(state, key, keeper, witness))
        }),
    };
    settle(groups, group, result, now);
}

/// Before each of `group`'s private requests: on the first, configure its
/// gate from its verified genesis and start it. A Group without one is left
/// not_configured and looked at again on its next request. A gate is started
/// again [`RETRY`] after its last start, open or not; a fenced one never.
pub(crate) fn ensure(session: &RemoteSession<'_>, group: Id) {
    let (Some(launch), Some(gate)) = (LAUNCH.get(), gate::installed()) else {
        return;
    };
    run(
        gate,
        &launch.groups,
        group,
        Instant::now(),
        || crate::genesis::gate_genesis(session, group),
        |genesis, named| launch.remotes(genesis, named),
    );
}

/// [`ensure`] for a bot socket, from the Group's stored genesis read through
/// its own session: a bot reply in a keeper-named Group needs the gate.
pub(crate) fn ensure_bot(session: &spaces_store::BotSession<'_>) {
    let (Some(launch), Some(gate)) = (LAUNCH.get(), gate::installed()) else {
        return;
    };
    let group = session.group();
    run(
        gate,
        &launch.groups,
        group,
        Instant::now(),
        || crate::genesis::gate_genesis_stored(group, session.genesis().ok()?),
        |genesis, named| launch.remotes(genesis, named),
    );
}

/// The admin socket's readiness of `group`: [`ensure`] it first from
/// `genesis`, as a client's first private request would, then report. A
/// Group another call is opening right now is reported closed, without
/// waiting for it. No shared lock is held while a keeper is asked.
pub(crate) fn readiness(group: Id, genesis: impl FnOnce() -> Option<Verified>) -> gate::Readiness {
    match (LAUNCH.get(), gate::installed()) {
        (Some(launch), Some(gate)) => readiness_with(
            gate,
            &launch.groups,
            group,
            Instant::now(),
            genesis,
            |g, k| launch.remotes(g, k),
        ),
        _ => gate::readiness(group),
    }
}

fn readiness_with(
    gate: &PrivateGate,
    groups: &Groups,
    group: Id,
    now: Instant,
    genesis: impl FnOnce() -> Option<Verified>,
    remotes: impl FnOnce(&Genesis, &Keepers) -> Option<Remotes>,
) -> gate::Readiness {
    run(gate, groups, group, now, genesis, remotes);
    let readiness = gate.readiness(group);
    let opening = matches!(
        groups.lock().unwrap_or_else(|e| e.into_inner()).get(&group),
        Some(Started::Opening)
    );
    if opening && readiness == gate::Readiness::NotConfigured {
        gate::Readiness::Closed(Closed::Unconfirmed)
    } else {
        readiness
    }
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

    mod ensure {
        use super::super::{run, Groups, Remotes, Started, RETRY};
        use crate::gate::tests::{
            confirm, doubles, genesis, keeper, key, member, G, K, ME, OTHER, W,
        };
        use crate::gate::{PrivateGate, Readiness};
        use crate::genesis::Verified;
        use groups_log::entry::Change;
        use groups_log::gate::Closed;
        use groups_log::keeper::Keeper;
        use groups_log::net::Genesis;
        use groups_log::witness::Witness;
        use spaces_core::wire::genesis::Keepers;
        use std::time::{Duration, Instant};

        fn verified() -> Option<Verified> {
            Some((
                genesis(),
                Genesis {
                    group: G,
                    owner: key(1).public_key(),
                    owner_stay: crate::gate::tests::ANA,
                    writer: ME,
                },
                Keepers {
                    keeper: key(99).public_key(),
                    witness: key(97).public_key(),
                },
            ))
        }

        fn remotes(_: &Genesis, _: &Keepers) -> Option<Remotes> {
            let keeper: Box<dyn Keeper + Send> = Box::new(K);
            let witness: Box<dyn Witness + Send> = Box::new(W);
            Some((key(99).public_key(), keeper, witness))
        }

        fn at(groups: &Groups) -> Option<&'static str> {
            groups.lock().unwrap().get(&G).map(|s| match s {
                Started::Opening => "opening",
                Started::Open(_) => "open",
                Started::Fenced => "fenced",
                Started::Closed(_) => "closed",
            })
        }

        #[test]
        fn a_group_without_verified_genesis_stays_not_configured() {
            doubles();
            let (gate, groups) = (PrivateGate::new(ME), Groups::default());
            let t0 = Instant::now();
            run(&gate, &groups, G, t0, || None, remotes);
            assert_eq!(gate.readiness(G), Readiness::NotConfigured);
            // Looked at again on the next request, and opens once it has one.
            assert_eq!(at(&groups), None);
            run(&gate, &groups, G, t0, verified, remotes);
            assert_eq!(
                gate.readiness(G),
                Readiness::Ready {
                    position: 0,
                    generation: 1
                }
            );
        }

        #[test]
        fn a_keeper_the_owner_did_not_name_is_never_opened() {
            use super::super::{owner_named, Remote};
            use groups_log::net::Endpoint;
            let remote = |n: u8| Remote {
                endpoint: Endpoint {
                    host: "k.example".into(),
                    port: 1,
                    ca: vec![],
                    spki: [0; 32],
                },
                key: key(n).public_key(),
            };
            let named = verified().unwrap().2;
            assert!(owner_named(&remote(99), &remote(97), &named));
            assert!(!owner_named(&remote(98), &remote(97), &named));
            assert!(!owner_named(&remote(99), &remote(96), &named));
            // Swapped roles are not the owner's choice either.
            assert!(!owner_named(&remote(97), &remote(99), &named));

            // With no remotes for it, the Group stays not_configured, and is
            // looked at again on its next request.
            doubles();
            let (gate, groups) = (PrivateGate::new(ME), Groups::default());
            run(&gate, &groups, G, Instant::now(), verified, |_, _| None);
            assert_eq!(gate.readiness(G), Readiness::NotConfigured);
            assert_eq!(at(&groups), None);
        }

        #[test]
        fn a_keeper_down_is_retried_after_thirty_seconds_and_then_opens() {
            doubles();
            let (gate, groups) = (PrivateGate::new(ME), Groups::default());
            let t0 = Instant::now();
            keeper(|k| k.down = true);
            run(&gate, &groups, G, t0, verified, remotes);
            assert_eq!(at(&groups), Some("closed"));
            keeper(|k| k.down = false);
            assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Unconfirmed));
            // Not before RETRY, even with the keeper back.
            run(
                &gate,
                &groups,
                G,
                t0 + RETRY - Duration::from_secs(1),
                verified,
                remotes,
            );
            assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Unconfirmed));
            let t1 = t0 + RETRY;
            run(&gate, &groups, G, t1, verified, remotes);
            assert_eq!(at(&groups), Some("open"));
            assert_eq!(
                gate.readiness(G),
                Readiness::Ready {
                    position: 0,
                    generation: 1
                }
            );
            // An open gate catches up with what the keeper confirmed since,
            // RETRY after its last start.
            confirm(1, member([2; 16], true), true);
            assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Unconfirmed));
            run(&gate, &groups, G, t1 + RETRY, verified, remotes);
            assert_eq!(
                gate.readiness(G),
                Readiness::Ready {
                    position: 1,
                    generation: 1
                }
            );
        }

        #[test]
        fn a_fenced_group_is_never_started_again() {
            doubles();
            confirm(
                1,
                Change::Fence {
                    generation: 2,
                    writer: OTHER,
                },
                true,
            );
            let (gate, groups) = (PrivateGate::new(ME), Groups::default());
            let t0 = Instant::now();
            run(&gate, &groups, G, t0, verified, remotes);
            assert_eq!(at(&groups), Some("fenced"));
            assert_eq!(gate.readiness(G), Readiness::Closed(Closed::Fenced));
            // Never asked again: a keeper down would show as closed.
            keeper(|k| k.down = true);
            run(&gate, &groups, G, t0 + RETRY * 100, verified, remotes);
            assert_eq!(at(&groups), Some("fenced"));
        }

        #[test]
        fn the_admin_readiness_call_opens_a_verified_group_on_its_own() {
            use super::super::readiness_with;
            doubles();
            let (gate, groups) = (PrivateGate::new(ME), Groups::default());
            let t0 = Instant::now();
            // No client request came first.
            assert_eq!(
                readiness_with(&gate, &groups, G, t0, verified, remotes),
                Readiness::Ready {
                    position: 0,
                    generation: 1
                }
            );
            // No genesis: not_configured, as before.
            assert_eq!(
                readiness_with(&gate, &groups, [7; 16], t0, || None, remotes),
                Readiness::NotConfigured
            );
            // Being opened by another call: closed, at once.
            groups.lock().unwrap().insert([8; 16], Started::Opening);
            assert_eq!(
                readiness_with(&gate, &groups, [8; 16], t0, verified, remotes),
                Readiness::Closed(Closed::Unconfirmed)
            );
        }

        #[test]
        fn a_group_another_request_is_opening_waits() {
            doubles();
            let (gate, groups) = (PrivateGate::new(ME), Groups::default());
            groups.lock().unwrap().insert(G, Started::Opening);
            run(&gate, &groups, G, Instant::now(), verified, remotes);
            assert_eq!(gate.readiness(G), Readiness::NotConfigured);
            // Configured by someone else meanwhile: ours is dropped.
            assert!(gate
                .configure(genesis(), key(99).public_key(), Box::new(K), Box::new(W))
                .is_ok());
            assert_eq!(
                gate.open_new(genesis(), key(99).public_key(), Box::new(K), Box::new(W)),
                Err(Closed::Unconfirmed)
            );
        }
    }
}
