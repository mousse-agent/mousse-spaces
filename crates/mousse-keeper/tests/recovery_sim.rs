//! SYNTHETIC SINGLE-MACHINE RECOVERY SIMULATION of the keeper design
//! (mousse `docs/plans/groups-keeper-interface.md` section 9).
//!
//! **This is not the two-machine recovery proof.** Everything runs on one
//! machine, over localhost, from one build, with generated keys, made-up
//! members and fresh temporary folders that are deleted at the end. It shows
//! the ordering and refusal logic, not failure-domain independence.
//!
//! What runs where:
//! - **Keeper**: the real `mousse-keeper` binary, a separate OS process with
//!   its own data folder, served over TLS WebSocket on 127.0.0.1. Its key is
//!   made with `mousse-keeper keygen`. Stopping it is a hard kill.
//! - **Witness**: a second OS process (this test binary re-run as the ignored
//!   test `witness_process`, because the keeper binary has no witness mode)
//!   serving a `SqliteWitness` through `mousse_keeper::Server`, with its own
//!   key and data folder, over TLS WebSocket on 127.0.0.1.
//! - **Server**: in this test process: `groups_log::gate::ServerGate` with
//!   `RemoteKeeper` and `RemoteWitness`, driven by a copy of the open and
//!   catch-up loop of `mousse-spaces` `gate::open` (crate-private there),
//!   including its delivery of keeper entries to a lagging witness. Its
//!   "stored state" is the `AccessState` it last folded, kept in memory; a
//!   restart builds a new gate from a stored copy. The server appends as the
//!   writer and then acknowledges to the witness; a crash between the two is
//!   repaired by the open loop (S2).
//!
//! Restores copy whole data folders (SQLite file, WAL and SHM) while the
//! process is stopped.
//!
//! Run: `cargo test -p mousse-keeper --test recovery_sim -- --nocapture --test-threads=1`

use groups_log::entry::{Change, Entry};
use groups_log::fold::AccessState;
use groups_log::gate::{authorize_send, fresh, Answer, Check, Closed, ServerGate, Witness as Seen};
use groups_log::keeper::{Keeper, KeeperError, SendReceipt};
use groups_log::net::{Endpoint, Genesis, RemoteKeeper, RemoteWitness};
use groups_log::witness::Witness;
use groups_log::{Error, GroupId, Hash, MessageId, Stay};
use mousse_keeper::{Held, Open, Server, Service};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData,
};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

const G: GroupId = [9; 16];
const ANA: Stay = [1; 16]; // the owner's membership
const PRIYA: Stay = [2; 16];
const BOB: Stay = [3; 16];
const OWNER: u8 = 1;
const SERVER: u8 = 60;
const WITNESS_KEY: u8 = 97;

fn key(n: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
}

fn genesis() -> Genesis {
    Genesis {
        group: G,
        owner: key(OWNER).public_key(),
        owner_stay: ANA,
        writer: key(SERVER).public_key().fingerprint(),
    }
}

fn genesis_state() -> AccessState {
    let g = genesis();
    AccessState::genesis(g.group, &g.owner, g.owner_stay, g.writer)
}

fn nonce() -> [u8; 32] {
    let mut n = [0; 32];
    getrandom::fill(&mut n).unwrap();
    n
}

fn log(run: &str, line: impl AsRef<str>) {
    println!("[{run}] {}", line.as_ref());
}

// ---------------------------------------------------------------- TLS

struct Tls {
    ca: Vec<u8>,
    /// Leaf, then CA: the keeper's CERT_DER file.
    chain: Vec<u8>,
    pkcs8: Vec<u8>,
    spki: [u8; 32],
}

fn tls() -> Tls {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(DnType::CommonName, "Synthetic simulation CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let authority = KeyPair::generate().unwrap();
    let root = ca.self_signed(&authority).unwrap();
    let issuer = Issuer::new(ca, authority);
    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
    let mut chain = cert.der().to_vec();
    chain.extend_from_slice(root.der());
    Tls {
        ca: root.der().to_vec(),
        chain,
        pkcs8: leaf_key.serialize_der(),
        spki: Sha256::digest(leaf_key.subject_public_key_info()).into(),
    }
}

// ---------------------------------------------------------------- processes

/// A keeper or witness process with its own data folder.
struct Proc {
    role: &'static str,
    /// Where its TLS files and key live (not restored).
    etc: PathBuf,
    /// Its data folder (restored by tests).
    data: PathBuf,
    tls: Tls,
    child: Option<Child>,
    port: u16,
}

impl Proc {
    fn endpoint(&self) -> Endpoint {
        Endpoint {
            host: "127.0.0.1".into(),
            port: self.port,
            ca: self.tls.ca.clone(),
            spki: self.tls.spki,
        }
    }

    fn start(&mut self) {
        assert!(self.child.is_none());
        let mut command = match self.role {
            "keeper" => {
                let mut c = Command::new(env!("CARGO_BIN_EXE_mousse-keeper"));
                c.arg("serve")
                    .arg(&self.data)
                    .arg("127.0.0.1:0")
                    .arg(self.etc.join("cert.der"))
                    .arg(self.etc.join("tls.pkcs8"))
                    .arg(self.etc.join("keeper.key"))
                    .arg(hex::encode(key(SERVER).public_key().as_bytes()));
                c.stdout(Stdio::null()).stderr(Stdio::piped());
                c
            }
            _ => {
                let mut c = Command::new(std::env::current_exe().unwrap());
                c.args([
                    "witness_process",
                    "--exact",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("SIM_WITNESS_ETC", &self.etc)
                .env("SIM_WITNESS_DATA", &self.data);
                c.stdout(Stdio::piped()).stderr(Stdio::null());
                c
            }
        };
        // No store of this binary is locked while the child may hold a copy.
        let starting = spaces_store::starting_children();
        let mut child = command.spawn().unwrap();
        drop(starting);
        let (marker, pipe): (&str, Box<dyn std::io::Read + Send>) = match self.role {
            "keeper" => (
                "mousse-keeper listening on ",
                Box::new(child.stderr.take().unwrap()),
            ),
            _ => (
                "SIM_WITNESS_LISTEN ",
                Box::new(child.stdout.take().unwrap()),
            ),
        };
        let mut lines = BufReader::new(pipe).lines();
        let addr = loop {
            let line = lines
                .next()
                .unwrap_or_else(|| panic!("{} exited before listening", self.role))
                .unwrap();
            if let Some(at) = line.find(marker) {
                break line[at + marker.len()..].trim().to_owned();
            }
        };
        // Keep draining so the child never blocks on a full pipe.
        std::thread::spawn(move || for _ in lines {});
        self.port = addr.rsplit_once(':').unwrap().1.parse().unwrap();
        self.child = Some(child);
    }

    /// Hard stop: TerminateProcess / SIGKILL, then wait for it to exit.
    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn snapshot(&mut self, into: &Path) {
        let was = self.child.is_some();
        self.kill();
        copy_dir(&self.data, into);
        if was {
            self.start();
        }
    }

    fn restore(&mut self, from: &Path) {
        let was = self.child.is_some();
        self.kill();
        std::fs::remove_dir_all(&self.data).unwrap();
        copy_dir(from, &self.data);
        if was {
            self.start();
        }
    }

    fn files(&self) -> String {
        let mut out: Vec<String> = std::fs::read_dir(&self.data)
            .unwrap()
            .flatten()
            .map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let short = name
                    .rsplit_once('.')
                    .map_or(name.clone(), |(_, ext)| ext.to_owned());
                format!("*.{short}={}B", e.metadata().unwrap().len())
            })
            .collect();
        out.sort();
        out.join(" ")
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.kill();
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

/// The witness process: `SqliteWitness` behind `mousse_keeper::Server`. Runs
/// only when the simulation starts it; ignored otherwise.
#[test]
#[ignore = "started as a separate process by the recovery simulation"]
fn witness_process() {
    let (Ok(etc), Ok(data)) = (
        std::env::var("SIM_WITNESS_ETC"),
        std::env::var("SIM_WITNESS_DATA"),
    ) else {
        return;
    };
    let etc = PathBuf::from(etc);
    let data = PathBuf::from(data);
    let read = |n: &str| std::fs::read(etc.join(n)).unwrap();
    let mut keeper_pub = [0; 65];
    hex::decode_to_slice(read("keeper.pub").trim_ascii(), &mut keeper_pub).unwrap();
    let keeper_pub = PublicKey::from_sec1(&keeper_pub).unwrap();
    let signer = key(WITNESS_KEY);
    let open_signer = signer.clone();
    let open: Open = Arc::new(move |g: &Genesis| -> Result<Held, KeeperError> {
        let w = groups_log::durable::SqliteWitness::open(
            &data.join(format!("{}.witness", hex::encode(g.group))),
            open_signer.clone(),
            &keeper_pub,
            &g.owner,
            g.group,
            g.owner_stay,
            g.writer,
        )?;
        Ok(Held::Witness(Box::new(w)))
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let server = Server::bind(
            "127.0.0.1:0".parse().unwrap(),
            &read("cert.der"),
            read("tls.pkcs8"),
            Service::new(signer, key(SERVER).public_key(), open),
        )
        .await
        .unwrap();
        println!("SIM_WITNESS_LISTEN {}", server.address().unwrap());
        std::io::stdout().flush().unwrap();
        server.run(std::future::pending()).await.unwrap();
    });
}

// ---------------------------------------------------------------- the server

/// The simulated Spaces server: gate, remotes, stored state.
struct Srv {
    gate: ServerGate,
    keeper: RemoteKeeper,
    witness: RemoteWitness,
    keeper_pub: PublicKey,
}

impl Srv {
    fn me() -> [u8; 32] {
        key(SERVER).public_key().fingerprint()
    }

    /// Boot from `stored`, closed until `open`.
    fn boot(env: &Env, stored: AccessState) -> Self {
        let keeper = RemoteKeeper::new(
            env.keeper.endpoint(),
            env.keeper_pub,
            key(SERVER),
            key(SERVER),
            genesis(),
        )
        .unwrap();
        let witness = RemoteWitness::new(
            env.witness.endpoint(),
            key(WITNESS_KEY).public_key(),
            env.keeper_pub,
            key(SERVER),
            genesis(),
        )
        .unwrap();
        Self {
            gate: ServerGate::new(
                env.keeper_pub,
                Some(key(WITNESS_KEY).public_key()),
                Self::me(),
                stored,
            ),
            keeper,
            witness,
            keeper_pub: env.keeper_pub,
        }
    }

    fn stored(&self) -> AccessState {
        self.gate.state().clone()
    }

    /// One start: a fresh nonce to keeper and witness, no catch-up.
    fn start_once(&mut self, run: &str) -> Result<(), Closed> {
        let n = nonce();
        self.gate.ask(n);
        let kp = match self.keeper.head(n) {
            Ok(p) => p,
            Err(e) => {
                log(run, format!("  keeper head: {e:?}"));
                return Err(Closed::Unconfirmed);
            }
        };
        let wp = self.witness.head(n);
        log(
            run,
            format!(
                "  start: server@{} keeper@{} witness@{}",
                self.gate.state().position,
                kp.position,
                wp.as_ref()
                    .map_or_else(|e| format!("{e:?}"), |p| p.position.to_string())
            ),
        );
        let witness = wp.as_ref().ok().map(|proof| Answer { proof, nonce: &n });
        self.gate.start(
            Answer {
                proof: &kp,
                nonce: &n,
            },
            witness,
        )
    }

    /// `mousse-spaces` `gate::open`'s witness step: when the witness's
    /// genuine proof is behind the keeper's, hand it the keeper's entries it
    /// lacks, receipts checked, before anything is counted as confirmed.
    fn bring_up_witness(&mut self, run: &str) -> Result<bool, Closed> {
        let n = nonce();
        let (Ok(kp), Ok(wp)) = (self.keeper.head(n), self.witness.head(n)) else {
            return Ok(false);
        };
        if wp.position >= kp.position {
            return Ok(false);
        }
        let confirmed = self
            .keeper
            .since(wp.position)
            .map_err(|_| Closed::Unconfirmed)?;
        for (entry, receipt) in &confirmed {
            if receipt.verify(&self.keeper_pub).is_err() || receipt.entry != entry.hash() {
                return Err(Closed::Unconfirmed);
            }
            self.witness
                .acknowledge(entry, receipt)
                .map_err(|_| Closed::NoWitness)?;
        }
        log(
            run,
            format!(
                "  witness@{} behind keeper@{}: delivered {} entries",
                wp.position,
                kp.position,
                confirmed.len()
            ),
        );
        Ok(true)
    }

    /// `mousse-spaces` `gate::open`: bring a lagging witness up, start, and
    /// on `Behind` catch up from the keeper (or the witness, when only it is
    /// ahead), up to four rounds.
    fn open(&mut self, run: &str) -> Result<(), Closed> {
        for _ in 0..4 {
            if self.bring_up_witness(run)? {
                continue;
            }
            match self.start_once(run) {
                Err(Closed::Behind) => {
                    log(run, "  -> Behind: catching up");
                    let at = self.gate.state().position;
                    let mut confirmed = self.keeper.since(at).map_err(|_| Closed::Unconfirmed)?;
                    if confirmed.is_empty() {
                        confirmed = self.witness.since(at).map_err(|_| Closed::Unconfirmed)?;
                        log(
                            run,
                            format!("  caught up {} from the witness", confirmed.len()),
                        );
                    } else {
                        log(
                            run,
                            format!("  caught up {} from the keeper", confirmed.len()),
                        );
                    }
                    self.gate
                        .catch_up(&confirmed)
                        .map_err(|_| Closed::Unconfirmed)?;
                }
                other => {
                    log(run, format!("  -> {other:?}"));
                    return other;
                }
            }
        }
        Err(Closed::Behind)
    }

    /// The owner signs `change` at the server's head.
    fn entry(&self, op: u8, change: Change) -> Entry {
        Entry::sign(&key(OWNER), G, [op; 16], self.gate.state().seen(), change)
    }

    /// Append at the keeper, acknowledge at the witness, fold, reopen.
    fn confirm(&mut self, run: &str, op: u8, change: Change) {
        let entry = self.entry(op, change);
        let receipt = self
            .keeper
            .append(&entry, self.gate.state().generation)
            .unwrap();
        self.witness.acknowledge(&entry, &receipt).unwrap();
        self.gate.catch_up(&[(entry, receipt)]).unwrap();
        assert_eq!(self.open(run), Ok(()));
    }

    /// Authorize (fresh keeper proof), commit at the keeper, acknowledge at
    /// the witness.
    fn send(&mut self, message: u8, readers: &[Stay]) -> Result<SendReceipt, KeeperError> {
        let intent = self
            .authorize(message, readers)
            .map_err(KeeperError::Refused)?;
        let receipt = self.keeper.commit_send(&intent)?;
        self.witness.acknowledge_send(&receipt)?;
        Ok(receipt)
    }

    fn authorize(
        &self,
        message: u8,
        readers: &[Stay],
    ) -> Result<groups_log::keeper::SendIntent, Error> {
        let n = nonce();
        let proof = self.keeper.head(n).map_err(|_| Error::Unconfirmed)?;
        let state = self.gate.state();
        authorize_send(
            state,
            &Check {
                proof: &proof,
                nonce: &n,
                keeper: &self.keeper_pub,
                witness: &Seen {
                    position: state.position,
                },
            },
            [message; 16] as MessageId,
            content(message),
            readers,
        )
    }

    /// Release `receipt`'s content to `reader` under a fresh keeper proof.
    fn release(&mut self, receipt: &SendReceipt, reader: &Stay) -> Result<(), Error> {
        let n = nonce();
        self.gate.ask(n);
        let kp = self.keeper.head(n).map_err(|_| Error::Unconfirmed)?;
        self.gate.release(
            receipt,
            &receipt.intent.content,
            reader,
            Answer {
                proof: &kp,
                nonce: &n,
            },
        )
    }
}

fn content(message: u8) -> Hash {
    Sha256::digest([b'c', message]).into()
}

fn member(stay: Stay, present: bool) -> Change {
    Change::Member { stay, present }
}

// ---------------------------------------------------------------- environment

struct Env {
    dir: tempfile::TempDir,
    keeper: Proc,
    witness: Proc,
    keeper_pub: PublicKey,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let make = |role: &'static str| {
            let etc = dir.path().join(format!("{role}-etc"));
            let data = dir.path().join(format!("{role}-data"));
            std::fs::create_dir_all(&etc).unwrap();
            std::fs::create_dir_all(&data).unwrap();
            let tls = tls();
            std::fs::write(etc.join("cert.der"), &tls.chain).unwrap();
            std::fs::write(etc.join("tls.pkcs8"), &tls.pkcs8).unwrap();
            Proc {
                role,
                etc,
                data,
                tls,
                child: None,
                port: 0,
            }
        };
        let mut keeper = make("keeper");
        let mut witness = make("witness");
        // A synthetic keeper key, made the way an operator would.
        let starting = spaces_store::starting_children();
        let out = Command::new(env!("CARGO_BIN_EXE_mousse-keeper"))
            .arg("keygen")
            .arg(keeper.etc.join("keeper.key"))
            .output()
            .unwrap();
        drop(starting);
        assert!(out.status.success());
        let hex_pub = String::from_utf8(out.stdout).unwrap();
        std::fs::write(witness.etc.join("keeper.pub"), hex_pub.trim()).unwrap();
        let mut raw = [0; 65];
        hex::decode_to_slice(hex_pub.trim(), &mut raw).unwrap();
        let keeper_pub = PublicKey::from_sec1(&raw).unwrap();
        keeper.start();
        witness.start();
        Self {
            dir,
            keeper,
            witness,
            keeper_pub,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn evidence(&self, run: &str, srv: &Srv) {
        let k = srv.keeper.since(0).map(|v| v.len());
        let w = srv.witness.since(0).map(|v| v.len());
        log(
            run,
            format!(
                "  evidence: keeper entries={k:?} [{}]; witness entries={w:?} [{}]",
                self.keeper.files(),
                self.witness.files()
            ),
        );
    }
}

/// Owner, Priya and Bob, confirmed at positions 1 and 2.
fn three_members(run: &str, env: &Env) -> Srv {
    let mut srv = Srv::boot(env, genesis_state());
    assert_eq!(srv.open(run), Ok(()));
    srv.confirm(run, 0x11, member(PRIYA, true));
    srv.confirm(run, 0x12, member(BOB, true));
    assert_eq!(srv.gate.state().position, 2);
    srv
}

// ---------------------------------------------------------------- scenarios

/// Scenario 1 (R2): the server's state is restored from before Bob's removal,
/// peers offline, keeper current: closed (`Behind`) until it catches up.
#[test]
fn s1_r2_pre_removal_restore_keeper_current_stays_closed() {
    let run = "S1/R2";
    log(
        run,
        "SIMULATION (single machine, synthetic): server restored from before a removal",
    );
    let env = Env::new();
    let mut srv = three_members(run, &env);
    let m0 = srv.send(0xA0, &[ANA, PRIYA, BOB]).unwrap();
    let before = srv.stored();
    srv.confirm(run, 0x13, member(BOB, false));
    log(
        run,
        "removal of Bob confirmed at keeper and witness (position 3)",
    );
    drop(srv);

    log(
        run,
        "server restored to its state at position 2 (Bob still a member), no device online",
    );
    let mut srv = Srv::boot(&env, before);
    assert_eq!(srv.start_once(run), Err(Closed::Behind));
    assert!(!srv.gate.is_open());
    assert_eq!(srv.release(&m0, &BOB), Err(Error::Unconfirmed));
    assert_eq!(srv.release(&m0, &PRIYA), Err(Error::Unconfirmed));
    log(
        run,
        "closed (Behind): nothing released to anyone, Bob included",
    );

    assert_eq!(srv.open(run), Ok(()));
    assert_eq!(srv.gate.state().position, 3);
    assert!(!srv.gate.state().members.contains(&BOB));
    assert_eq!(srv.release(&m0, &BOB), Err(Error::NotAllowed));
    assert_eq!(srv.release(&m0, &PRIYA), Ok(()));
    log(
        run,
        "after catch-up: open at 3; Bob refused (NotAllowed), Priya served",
    );
    env.evidence(run, &srv);
}

/// Scenario 2 (R1, part of R7): the keeper commits Bob's removal, the server
/// crashes before recording the receipt.
#[test]
fn s2_r1_lost_confirmation_recovers_without_double_apply() {
    let run = "S2/R1";
    log(
        run,
        "SIMULATION (single machine, synthetic): keeper commits, server crashes before recording",
    );
    let mut env = Env::new();
    let srv = three_members(run, &env);
    let before = srv.stored();
    let removal = srv.entry(0x13, member(BOB, false));
    let mut srv = srv;
    let first = srv.keeper.append(&removal, 1).unwrap();
    log(run, format!("keeper committed removal at position {}; server crashes now (no receipt stored, witness not told)", first.position));
    drop(srv);

    log(
        run,
        "keeper process killed and restarted from its own folder",
    );
    env.keeper.kill();
    env.keeper.start();

    let mut srv = Srv::boot(&env, before);
    let opened = srv.open(run);
    log(
        run,
        format!("open loop (as mousse-spaces gate::open): {opened:?}"),
    );
    assert_eq!(opened, Ok(()));
    assert_eq!(srv.gate.state().position, 3, "caught up from the keeper");
    assert_eq!(srv.witness.since(0).unwrap().len(), 3, "witness brought up");
    assert!(!srv.gate.state().members.contains(&BOB));
    log(run, "RESOLVED: the open loop handed the lost entry to the witness first, then opened at 3 with Bob out");

    // Recovery: resubmit the same op. The keeper answers with the first receipt.
    let again = srv.keeper.append(&removal, 1).unwrap();
    assert_eq!(again, first);
    assert_eq!(srv.keeper.since(0).unwrap().len(), 3);
    log(
        run,
        "same op resubmitted: identical receipt, keeper still holds 3 entries (no double apply)",
    );
    let changed = Entry::sign(
        &key(OWNER),
        G,
        [0x13; 16],
        removal.seen,
        member(PRIYA, false),
    );
    assert_eq!(srv.keeper.append(&changed, 1), Err(KeeperError::Conflict));
    log(run, "same op, other change: Conflict");
    let twice = srv.witness.acknowledge(&removal, &first);
    assert_eq!(twice, Ok(()));
    log(
        run,
        format!("witness asked again for an entry it holds: {twice:?} (idempotent)"),
    );
    assert_eq!(srv.open(run), Ok(()));
    assert_eq!(srv.gate.state().position, 3);
    assert_eq!(srv.witness.since(0).unwrap().len(), 3);
    log(
        run,
        "open at 3 with Bob out; keeper and witness each hold 3 entries",
    );
    env.evidence(run, &srv);
}

/// Scenario 3 (with R6): remaining readers keep access after a confirmed
/// removal; the removed member gets nothing after it.
#[test]
fn s3_remaining_readers_keep_access_removed_member_gets_nothing() {
    let run = "S3";
    log(
        run,
        "SIMULATION (single machine, synthetic): readers after a removal",
    );
    let env = Env::new();
    let mut srv = three_members(run, &env);
    let m0 = srv.send(0xA0, &[ANA, PRIYA, BOB]).unwrap();
    assert_eq!(srv.release(&m0, &BOB), Ok(()));
    // Authorized now, committed after the removal (R6).
    let late = srv.authorize(0xA1, &[ANA, PRIYA, BOB]).unwrap();

    srv.gate.removal_pending(BOB);
    assert_eq!(srv.release(&m0, &BOB), Err(Error::NotAllowed));
    assert_eq!(srv.release(&m0, &PRIYA), Ok(()));
    log(run, "removal pending: Bob refused at once, Priya served");

    srv.confirm(run, 0x13, member(BOB, false));
    log(run, "removal confirmed (position 3)");
    assert_eq!(srv.release(&m0, &PRIYA), Ok(()));
    assert_eq!(srv.release(&m0, &ANA), Ok(()));
    assert_eq!(srv.release(&m0, &BOB), Err(Error::NotAllowed));
    log(run, "older send: Ana and Priya served, Bob NotAllowed");

    let stale = srv.keeper.commit_send(&late);
    assert!(matches!(stale, Err(KeeperError::Stale { .. })), "{stale:?}");
    log(
        run,
        format!("send authorized before the removal, committed after: {stale:?}"),
    );
    let m1 = srv.send(0xA1, &[ANA, PRIYA]).unwrap();
    assert_eq!(m1.position, 3);
    let replay = srv.keeper.commit_send(&m1.intent).unwrap();
    assert_eq!(replay, m1);
    log(
        run,
        "resealed without Bob, committed once at position 3; retry returns the same receipt",
    );
    assert_eq!(srv.release(&m1, &PRIYA), Ok(()));
    assert_eq!(srv.release(&m1, &BOB), Err(Error::NotAllowed));
    assert_eq!(srv.authorize(0xA2, &[ANA, BOB]), Err(Error::NotAllowed));
    log(
        run,
        "new send: Priya served, Bob NotAllowed; a send naming Bob is not authorized",
    );

    // A stale response: an old proof, or one asked with another nonce.
    let n = nonce();
    let kp = srv.keeper.head(n).unwrap();
    srv.gate.ask(n);
    assert_eq!(
        srv.gate.release(
            &m1,
            &m1.intent.content,
            &PRIYA,
            Answer {
                proof: &kp,
                nonce: &n
            }
        ),
        Ok(())
    );
    assert_eq!(
        srv.gate.release(
            &m1,
            &m1.intent.content,
            &PRIYA,
            Answer {
                proof: &kp,
                nonce: &n
            }
        ),
        Err(Error::Unconfirmed)
    );
    log(run, "replayed proof (nonce already taken): Unconfirmed");
    env.evidence(run, &srv);
}

/// Scenario 4 (R3): server and keeper restored together; witness current.
#[test]
fn s4_r3_joint_rollback_with_current_witness_stays_closed() {
    let run = "S4/R3";
    log(
        run,
        "SIMULATION (single machine, synthetic): server and keeper restored together",
    );
    let mut env = Env::new();
    let mut srv = three_members(run, &env);
    let m0 = srv.send(0xA0, &[ANA, PRIYA, BOB]).unwrap();
    let before = srv.stored();
    let keeper_copy = env.path("keeper-at-2");
    env.keeper.snapshot(&keeper_copy);
    let mut srv2 = Srv::boot(&env, before.clone());
    assert_eq!(srv2.open(run), Ok(()));
    srv2.confirm(run, 0x13, member(BOB, false));
    log(run, "removal confirmed at keeper and witness (position 3)");
    drop((srv, srv2));

    env.keeper.restore(&keeper_copy);
    let before_again = before.clone();
    let mut srv = Srv::boot(&env, before);
    assert_eq!(srv.keeper.head(nonce()).unwrap().position, 2);
    log(
        run,
        "keeper and server restored to position 2; witness still at 3",
    );
    let opened = srv.open(run);
    assert!(opened.is_err(), "{opened:?}");
    assert!(!srv.gate.is_open());
    assert_eq!(srv.release(&m0, &BOB), Err(Error::Unconfirmed));
    log(
        run,
        format!("closed ({opened:?}): the witness disagrees; nothing released"),
    );
    drop(srv);

    // The operator step: keeper stopped, a copy of the witness's file, import.
    env.keeper.kill();
    let copy = env.path("witness-copy");
    env.witness.snapshot(&copy);
    let witness_file = copy.join(format!("{}.witness", hex::encode(G)));
    let import = |file: &Path| {
        let _starting = spaces_store::starting_children();
        Command::new(env!("CARGO_BIN_EXE_mousse-keeper"))
            .arg("import")
            .arg(&env.keeper.data)
            .arg(env.keeper.etc.join("keeper.key"))
            .arg(file)
            .output()
            .unwrap()
    };
    let out = import(&witness_file);
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        said.contains("imported 1 entries; keeper holds 3"),
        "{said}"
    );
    log(
        run,
        format!("operator: mousse-keeper import: {}", said.trim()),
    );
    let again = import(&witness_file);
    assert!(String::from_utf8_lossy(&again.stdout).contains("imported 0 entries"));
    log(run, "import again: nothing more to take");
    env.keeper.start();
    let mut srv = Srv::boot(&env, before_again);
    assert_eq!(srv.open(run), Ok(()));
    assert_eq!(srv.gate.state().position, 3);
    assert!(!srv.gate.state().members.contains(&BOB));
    assert_eq!(srv.release(&m0, &BOB), Err(Error::NotAllowed));
    log(run, "keeper restarted: open at 3, Bob refused (NotAllowed)");
    env.evidence(run, &srv);
}

/// Scenario 5: no witness, closed; a stale witness of the same history is
/// brought up from the keeper's checked entries, then open.
#[test]
fn s5_without_a_current_witness_stays_closed() {
    let run = "S5";
    log(
        run,
        "SIMULATION (single machine, synthetic): witness down or stale",
    );
    let mut env = Env::new();
    let srv = three_members(run, &env);
    let at2 = srv.stored();
    drop(srv);

    env.witness.kill();
    let mut srv = Srv::boot(&env, at2.clone());
    assert_eq!(srv.open(run), Err(Closed::NoWitness));
    log(run, "witness down: NoWitness");
    env.witness.start();
    let mut srv = Srv::boot(&env, at2);
    assert_eq!(srv.open(run), Ok(()));
    log(run, "allowed case: witness back, open");

    let witness_old = env.path("witness-at-2");
    env.witness.snapshot(&witness_old);
    let mut srv = Srv::boot(&env, srv.stored());
    assert_eq!(srv.open(run), Ok(()));
    srv.confirm(run, 0x13, member(BOB, false));
    let at3 = srv.stored();
    let witness_now = env.path("witness-at-3");
    env.witness.snapshot(&witness_now);
    env.witness.restore(&witness_old);
    let mut srv = Srv::boot(&env, at3.clone());
    let opened = srv.open(run);
    assert_eq!(opened, Ok(()));
    assert_eq!(srv.witness.since(0).unwrap().len(), 3);
    log(
        run,
        "witness restored to position 2 (stale, same history): brought up from the keeper's checked entries, then open",
    );
    env.witness.restore(&witness_now);
    let mut srv = Srv::boot(&env, at3);
    assert_eq!(srv.open(run), Ok(()));
    log(run, "allowed case: current witness, open at 3");
    env.evidence(run, &srv);
}

/// Whether the server would serve `device` of `stay` now, as `mousse-spaces`
/// `check_release` decides: open gate, fresh keeper proof matching its
/// state, and the device among the stay's confirmed devices.
fn serves_device(srv: &Srv, stay: &Stay, device: &[u8; 32]) -> Result<(), Error> {
    if !srv.gate.is_open() {
        return Err(Error::Unconfirmed);
    }
    let n = nonce();
    let proof = srv.keeper.head(n).map_err(|_| Error::Unconfirmed)?;
    let state = srv.gate.state();
    fresh(
        state,
        &Check {
            proof: &proof,
            nonce: &n,
            keeper: &srv.keeper_pub,
            witness: &Seen {
                position: state.position,
            },
        },
    )?;
    if !state.device_present(stay, device) {
        return Err(Error::NotAllowed);
    }
    Ok(())
}

/// Scenario 6 (R2, devices): the server's state is restored from before a
/// device revocation, peers offline, keeper and witness current.
#[test]
fn s6_r2_pre_revocation_restore_refuses_that_device() {
    let run = "S6/R2";
    log(
        run,
        "SIMULATION (single machine, synthetic): server restored from before a device revocation",
    );
    let env = Env::new();
    let mut srv = three_members(run, &env);
    let lost = key(21).public_key().fingerprint();
    let kept = key(22).public_key().fingerprint();
    for (op, device) in [(0x14, lost), (0x15, kept)] {
        srv.confirm(
            run,
            op,
            Change::Device {
                stay: PRIYA,
                device,
                present: true,
            },
        );
    }
    assert_eq!(serves_device(&srv, &PRIYA, &lost), Ok(()));
    let before = srv.stored();
    srv.confirm(
        run,
        0x16,
        Change::Device {
            stay: PRIYA,
            device: lost,
            present: false,
        },
    );
    log(
        run,
        "Priya's lost device revoked, confirmed at keeper and witness (position 5)",
    );
    assert_eq!(serves_device(&srv, &PRIYA, &lost), Err(Error::NotAllowed));
    drop(srv);

    log(
        run,
        "server restored to position 4 (the device still Priya's), no device online",
    );
    let mut srv = Srv::boot(&env, before);
    assert!(srv.gate.state().device_present(&PRIYA, &lost));
    assert_eq!(srv.start_once(run), Err(Closed::Behind));
    assert_eq!(serves_device(&srv, &PRIYA, &lost), Err(Error::Unconfirmed));
    log(run, "closed (Behind): the revoked device gets nothing");
    assert_eq!(srv.open(run), Ok(()));
    assert_eq!(srv.gate.state().position, 5);
    assert_eq!(serves_device(&srv, &PRIYA, &lost), Err(Error::NotAllowed));
    assert_eq!(serves_device(&srv, &PRIYA, &kept), Ok(()));
    log(
        run,
        "after catch-up: open at 5; the revoked device refused (NotAllowed), her other device served",
    );
    env.evidence(run, &srv);
}

/// R4: all three restored from one old copy. The design's known limit: the
/// server opens on old state. Recorded as an expected failure, not a pass.
#[test]
fn r4_all_three_restored_opens_on_old_state_expected_failure() {
    let run = "R4";
    log(run, "SIMULATION (single machine, synthetic): server, keeper and witness restored from one old copy");
    let mut env = Env::new();
    let mut srv = three_members(run, &env);
    let m0 = srv.send(0xA0, &[ANA, PRIYA, BOB]).unwrap();
    let before = srv.stored();
    let (k_old, w_old) = (env.path("keeper-at-2"), env.path("witness-at-2"));
    env.keeper.snapshot(&k_old);
    env.witness.snapshot(&w_old);
    let mut srv2 = Srv::boot(&env, before.clone());
    assert_eq!(srv2.open(run), Ok(()));
    srv2.confirm(run, 0x13, member(BOB, false));
    log(
        run,
        "removal confirmed at position 3; a remaining member's device saw it",
    );
    let device_saw = srv2.stored().position;
    drop((srv, srv2));

    env.keeper.restore(&k_old);
    env.witness.restore(&w_old);
    let mut srv = Srv::boot(&env, before);
    assert_eq!(srv.open(run), Ok(()));
    assert!(srv.gate.state().members.contains(&BOB));
    assert_eq!(srv.release(&m0, &BOB), Ok(()));
    log(
        run,
        "EXPECTED FAILURE OF THE DESIGN: open at 2, Bob a member again, content released to Bob",
    );

    // What still catches it: a device that saw position 3 checks the proof.
    let n = nonce();
    let proof = srv.keeper.head(n).unwrap();
    let device = fresh(
        srv.gate.state(),
        &Check {
            proof: &proof,
            nonce: &n,
            keeper: &env.keeper_pub,
            witness: &Seen {
                position: device_saw,
            },
        },
    );
    assert_eq!(device, Err(Error::Unconfirmed));
    log(run, format!("a device holding a proof of position {device_saw} refuses the restored keeper's proof: {device:?}"));
    env.evidence(run, &srv);
}

// ---------------------------------------------------------------- S7: rights

/// The server's `spaces-store`: a real Group store in its own folder, holding
/// the rights rows the current server reads (`bot_rights`, `bot_right_roles`,
/// `role_members`). Mina owns it; Jo (log stay PRIYA) is a member; Jo's bot
/// Build answers.
struct StoreSide {
    root: PathBuf,
    store: Option<spaces_store::Service>,
    group: spaces_core::Id,
    general: spaces_core::Id,
    owner: spaces_core::Id,
    jo: spaces_core::Id,
    build: spaces_core::Id,
}

const MINA: u8 = 31;
const JO: u8 = 32;
const BUILD: u8 = 33;
const OPS: [u8; 16] = [0x0b; 16];
const ANSWER_RIGHT: [u8; 16] = [0x0c; 16];

impl StoreSide {
    fn new(root: PathBuf) -> Self {
        use spaces_core::Command::{Admit, RegisterBot};
        std::fs::create_dir_all(&root).unwrap();
        let mut store = spaces_store::Service::open(&root).unwrap();
        let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
        let mina = store.session(g.group, &key(MINA)).unwrap();
        let jo = mina
            .apply(
                [2; 16],
                1,
                Admit {
                    display: "Jo".into(),
                    key: key(JO).public_key(),
                    admin: false,
                },
            )
            .unwrap()
            .id;
        let as_jo = store.session(g.group, &key(JO)).unwrap();
        let build = as_jo
            .apply(
                [3; 16],
                2,
                RegisterBot {
                    name: "Build".into(),
                    key: key(BUILD).public_key(),
                },
            )
            .unwrap()
            .id;
        Self {
            root,
            store: Some(store),
            group: g.group,
            general: g.general,
            owner: g.owner,
            jo,
            build,
        }
    }

    fn store(&self) -> &spaces_store::Service {
        self.store.as_ref().unwrap()
    }

    fn owner_does(&self, op: u8, command: spaces_core::Command) {
        let s = self.store().session(self.group, &key(MINA)).unwrap();
        let rev = s.view().unwrap().revision;
        s.apply([op; 16], rev, command).unwrap();
    }

    fn answer_right(&self, roles: Vec<spaces_core::Id>) -> spaces_core::Command {
        spaces_core::Command::SetAnswerRight {
            bot: self.build,
            right: spaces_core::rights::AnswerRight {
                everyone: false,
                roles,
                people: vec![],
            },
        }
    }

    /// What the current server says Jo may do with Build, from its own disk:
    /// `spaces_store::rights::may_ask` behind `Session::answer_right`, the
    /// same predicate as `check_reply` (bot reply commit), `bots::mentions`
    /// (`allowed`) and the request chain check (`requests.rs`).
    fn jo_may_ask(&self) -> Option<bool> {
        let s = self.store().session(self.group, &key(JO)).unwrap();
        s.answer_right(self.build).unwrap().allowed
    }

    /// Restricted work through the real store, asked as the server asks it
    /// when its gate confirms nothing for this right: Build's own private
    /// answer in a conversation Jo reads, and Jo's read of that
    /// conversation's keys with no confirmed authority (D5, stage4-d5
    /// 1c844ac). `n` keeps each run's IDs apart.
    fn restricted_use(&self, n: u8) -> (spaces_store::Result<u64>, spaces_store::Result<()>) {
        use spaces_core::wire::{owner::KeeperReceipt, Message};
        // A keeper double that releases to exactly the readers asked.
        struct Releasing;
        impl spaces_store::Releaser for Releasing {
            fn release(
                &mut self,
                r: &spaces_store::Release,
            ) -> Result<Vec<u8>, spaces_store::ConfirmError> {
                Ok(KeeperReceipt {
                    group: r.group,
                    message: r.message,
                    content: r.content,
                    readers: r.readers.clone(),
                    head: [0; 32],
                    generation: 1,
                    position: 0,
                    signature: vec![0; 64],
                }
                .encode())
            }
        }
        let conv = [n; 16];
        let msg = |author: u8, member: spaces_core::Id, id: u8| {
            Message {
                group: self.group,
                channel: conv,
                id: [id; 16],
                member,
                author: key(author).public_key(),
                created: 1,
                text: "c2VhbGVk".into(),
            }
            .signed(&key(author))
            .unwrap()
        };
        let mut readers = vec![self.owner, self.jo];
        readers.sort_unstable();
        let mina = self.store().session(self.group, &key(MINA)).unwrap();
        mina.private_start(
            conv,
            self.general,
            None,
            &[self.jo],
            &msg(MINA, self.owner, n),
            &spaces_store::EpochKey {
                readers,
                bots: vec![self.build],
                // No device enrolled a seal key in this store.
                devices: vec![],
                record: vec![1],
                abilities: None,
            },
            Some(&mut Releasing),
        )
        .unwrap();
        let bot = self.store().session(self.group, &key(BUILD)).unwrap();
        let answer = bot.private_send(
            conv,
            1,
            &msg(BUILD, self.jo, n.wrapping_add(100)),
            Some(&mut Releasing),
        );
        let jo = self.store().session(self.group, &key(JO)).unwrap();
        let keys = jo.private_open(conv, 0, None).map(|_| ());
        (answer, keys)
    }

    /// Store this Group's signed genesis naming `keeper` and `witness`: the
    /// Group has a confirmed source for its rights from now on.
    fn name_keepers(&self, keeper: PublicKey, witness: PublicKey) {
        use spaces_core::wire::genesis::{GenesisRecord, Keepers};
        let signed = GenesisRecord {
            group: self.group,
            owner_device: key(MINA).public_key(),
            owner_stay: self.owner,
            writer: key(SERVER).public_key().fingerprint(),
            created_at: 1,
            keepers: Some(Keepers { keeper, witness }),
            local: false,
        }
        .signed_with(&key(MINA))
        .unwrap();
        self.store()
            .session(self.group, &key(MINA))
            .unwrap()
            .submit_genesis(&signed)
            .unwrap();
    }

    /// An open-channel answer through the real store: Jo mentions Build in
    /// General (message `n`), and Build replies naming that mention, as the
    /// bot socket's `send` does (`BotSession::send`, `check_reply`).
    fn channel_answer(
        &self,
        n: u8,
        answers: Option<&mut dyn spaces_store::Answers>,
    ) -> spaces_store::Result<spaces_store::Ack> {
        use spaces_core::wire::{Message, Meta};
        let sign =
            |author: u8, id: u8, mentions: Vec<spaces_core::Id>, bot: Option<spaces_core::Id>| {
                let raw = Message {
                    group: self.group,
                    channel: self.general,
                    id: [id; 16],
                    member: self.jo,
                    author: key(author).public_key(),
                    created: 1,
                    text: format!("Message {id}"),
                }
                .signed(&key(author))
                .unwrap();
                let meta = Meta::for_message(&raw, mentions, bot)
                    .unwrap()
                    .signed_with(&key(author))
                    .unwrap();
                (raw, meta)
            };
        let (ask, ask_meta) = sign(JO, n, vec![self.build], None);
        self.store()
            .session(self.group, &key(JO))
            .unwrap()
            .send_with(&ask, Some(&ask_meta), 1)
            .unwrap();
        let (reply, reply_meta) = sign(BUILD, n.wrapping_add(100), vec![], Some(self.build));
        self.store()
            .session(self.group, &key(BUILD))
            .unwrap()
            .send_reply(
                &reply,
                &reply_meta,
                spaces_store::Extra::default(),
                &spaces_core::wire::bots::Reply {
                    question: [n; 16],
                    ..Default::default()
                },
                answers,
                1,
            )
    }

    fn snapshot(&mut self, into: &Path) {
        self.store = None;
        copy_tree(&self.root, into);
        self.store = Some(spaces_store::Service::open(&self.root).unwrap());
    }

    fn restore(&mut self, from: &Path) {
        self.store = None;
        std::fs::remove_dir_all(&self.root).unwrap();
        copy_tree(from, &self.root);
        self.store = Some(spaces_store::Service::open(&self.root).unwrap());
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}

/// The D5 rule (store-only rights never count), as `stage4-d5` a2a90fa
/// writes `PrivateGate::may_ask`: an open gate whose state a fresh keeper
/// proof confirms, the member present, and a confirmed `answer` right for
/// the bot that holds the member. `Unconfirmed` is cannot_check. A model of
/// that commit's predicate, run here on the simulated server's gate.
fn confirmed_may_ask(srv: &Srv, bot: &[u8; 16], stay: &Stay) -> Result<(), Error> {
    if !srv.gate.is_open() {
        return Err(Error::Unconfirmed);
    }
    let n = nonce();
    let proof = srv.keeper.head(n).map_err(|_| Error::Unconfirmed)?;
    let state = srv.gate.state();
    fresh(
        state,
        &Check {
            proof: &proof,
            nonce: &n,
            keeper: &srv.keeper_pub,
            witness: &Seen {
                position: state.position,
            },
        },
    )?;
    if !state.members.contains(stay) {
        return Err(Error::NotAllowed);
    }
    let held = state
        .rights
        .values()
        .any(|r| r.bot == *bot && r.ability == "answer" && state.holds(&r.id, stay));
    held.then_some(()).ok_or(Error::Unconfirmed)
}

/// Scenario 7 (R2, rights): a right granted through a role is revoked and
/// confirmed by the keeper and witness processes; the server's store and
/// state are restored from before the revocation, honest peers offline.
#[test]
fn s7_r2_restored_revoked_right() {
    use groups_log::entry::{Right, Subject};
    let run = "S7/R2";
    log(
        run,
        "SIMULATION (single machine, synthetic): server store restored from before a right revocation",
    );
    let env = Env::new();
    log(
        run,
        format!(
            "keeper pid={} witness pid={} (independent processes, own folders)",
            env.keeper.child.as_ref().unwrap().id(),
            env.witness.child.as_ref().unwrap().id()
        ),
    );
    let mut srv = three_members(run, &env);
    let mut store = StoreSide::new(env.path("server-store"));
    let bot: [u8; 16] = store.build;

    // Grant through a role, at the keeper and witness and in the store.
    srv.confirm(
        run,
        0x21,
        Change::Role {
            role: OPS,
            version: 1,
            members: vec![PRIYA],
        },
    );
    srv.confirm(
        run,
        0x22,
        Change::Right(Right {
            id: ANSWER_RIGHT,
            version: 1,
            bot,
            ability: "answer".into(),
            to: vec![Subject::Role(OPS)],
        }),
    );
    store.owner_does(
        0x21,
        spaces_core::Command::SaveRole {
            role: OPS,
            name: "Ops".into(),
            members: vec![store.jo],
        },
    );
    store.owner_does(0x22, store.answer_right(vec![OPS]));
    assert_eq!(confirmed_may_ask(&srv, &bot, &PRIYA), Ok(()));
    assert_eq!(store.jo_may_ask(), Some(true));
    log(
        run,
        "granted through role Ops (position 4): confirmed rule Ok, store allowed=Some(true)",
    );

    let before = srv.stored();
    store.snapshot(&env.path("server-store-at-4"));

    srv.confirm(
        run,
        0x23,
        Change::RightRevoked {
            right: ANSWER_RIGHT,
            version: 2,
        },
    );
    store.owner_does(0x23, store.answer_right(vec![]));
    assert_eq!(
        confirmed_may_ask(&srv, &bot, &PRIYA),
        Err(Error::Unconfirmed)
    );
    assert_eq!(store.jo_may_ask(), Some(false));
    log(run, "revoked, confirmed at keeper and witness (position 5): confirmed rule Unconfirmed, store allowed=Some(false)");
    drop(srv);

    log(
        run,
        "server store and state restored to position 4, no device online",
    );
    store.restore(&env.path("server-store-at-4"));
    let mut srv = Srv::boot(&env, before);

    // Before any access: closed, and the confirmed rule can't check.
    assert_eq!(srv.start_once(run), Err(Closed::Behind));
    let gate_before = confirmed_may_ask(&srv, &bot, &PRIYA);
    assert_eq!(gate_before, Err(Error::Unconfirmed));
    log(
        run,
        format!("before catch-up, confirmed rule (D5): {gate_before:?} = cannot_check"),
    );
    let disk_before = store.jo_may_ask();
    log(
        run,
        format!("before catch-up, store rule (this revision's server): allowed={disk_before:?}"),
    );
    // D5: restricted use of the revived right is refused before catch-up.
    let (answer, keys) = store.restricted_use(0x41);
    assert!(
        matches!(answer, Err(spaces_store::Error::Unconfirmed)),
        "{answer:?}"
    );
    assert!(
        matches!(keys, Err(spaces_store::Error::Unconfirmed)),
        "{keys:?}"
    );
    log(
        run,
        "before catch-up, restricted use through the store: Build's private answer and Jo's key read are cannot_check",
    );

    assert_eq!(srv.open(run), Ok(()));
    assert_eq!(srv.gate.state().position, 5);
    assert!(!srv.gate.state().rights.contains_key(&ANSWER_RIGHT));
    let gate_after = confirmed_may_ask(&srv, &bot, &PRIYA);
    assert_eq!(gate_after, Err(Error::Unconfirmed));
    log(run, format!("after catch-up (open at 5): right absent from confirmed state; confirmed rule {gate_after:?}"));
    let disk_after = store.jo_may_ask();
    log(
        run,
        format!("after catch-up, store rule: allowed={disk_after:?}"),
    );

    // D5: and after catch-up, with the right absent from the confirmed state.
    let (answer, keys) = store.restricted_use(0x42);
    assert!(
        matches!(answer, Err(spaces_store::Error::Unconfirmed)),
        "{answer:?}"
    );
    assert!(
        matches!(keys, Err(spaces_store::Error::Unconfirmed)),
        "{keys:?}"
    );
    log(
        run,
        "after catch-up, restricted use through the store: still cannot_check",
    );

    // The restored disk still says allowed: display guidance only (D4). It
    // is never what restricted work is decided on (D5): that waits for a
    // right confirmed at the gate's head, which stays revoked.
    assert_eq!(disk_before, Some(true));
    assert_eq!(disk_after, Some(true));
    log(
        run,
        "the restored store's allowed=Some(true) (spaces-store rights::may_ask) is display guidance only; \
         private answers and key release are refused on it before and after catch-up, and the confirmed rule keeps the right revoked",
    );
    env.evidence(run, &srv);
}

/// The simulated server's gate as the store's `Answers`: the confirmed rule
/// above, with Jo's store member ID mapped to the log stay PRIYA.
struct SimAnswers<'a> {
    srv: &'a Srv,
    jo: spaces_core::Id,
}

impl spaces_store::Answers for SimAnswers<'_> {
    fn may_ask(
        &mut self,
        bot: spaces_core::Id,
        member: spaces_core::Id,
    ) -> Result<(), spaces_store::Refused> {
        if member != self.jo {
            return Err(spaces_store::Refused::Unconfirmed);
        }
        match confirmed_may_ask(self.srv, &bot, &PRIYA) {
            Ok(()) => Ok(()),
            Err(Error::NotAllowed) => Err(spaces_store::Refused::Denied),
            Err(_) => Err(spaces_store::Refused::Unconfirmed),
        }
    }
}

/// Scenario 8 (R2, rights, open channel): as S7, in a Group whose genesis
/// names its keeper and witness, the server's store and state are restored
/// from before a confirmed revocation of Build's answer right. An open-channel
/// answer on that right must be refused (cannot_check) before catch-up and
/// stay refused after: a confirmed revocation survives the restore.
#[test]
fn s8_r2_restored_revoked_right_open_channel_answer() {
    use groups_log::entry::{Right, Subject};
    let run = "S8/R2";
    log(
        run,
        "SIMULATION (single machine, synthetic): open-channel answer on a right revoked before a store restore",
    );
    let env = Env::new();
    let mut srv = three_members(run, &env);
    let mut store = StoreSide::new(env.path("server-store"));
    store.name_keepers(env.keeper_pub, key(WITNESS_KEY).public_key());
    let bot: [u8; 16] = store.build;

    srv.confirm(
        run,
        0x21,
        Change::Role {
            role: OPS,
            version: 1,
            members: vec![PRIYA],
        },
    );
    srv.confirm(
        run,
        0x22,
        Change::Right(Right {
            id: ANSWER_RIGHT,
            version: 1,
            bot,
            ability: "answer".into(),
            to: vec![Subject::Role(OPS)],
        }),
    );
    store.owner_does(
        0x21,
        spaces_core::Command::SaveRole {
            role: OPS,
            name: "Ops".into(),
            members: vec![store.jo],
        },
    );
    store.owner_does(0x22, store.answer_right(vec![OPS]));
    assert_eq!(confirmed_may_ask(&srv, &bot, &PRIYA), Ok(()));
    log(run, "granted through role Ops at keeper, witness and store");
    // Confirmed at the head: Build answers. Without the gate it can't check.
    let jo = store.jo;
    let answered = store.channel_answer(0x50, Some(&mut SimAnswers { srv: &srv, jo }));
    assert!(answered.is_ok(), "{answered:?}");
    assert!(matches!(
        store.channel_answer(0x4f, None),
        Err(spaces_store::Error::Unconfirmed)
    ));
    log(run, "confirmed right: answered; no gate: cannot_check");

    let before = srv.stored();
    store.snapshot(&env.path("server-store-at-4"));
    srv.confirm(
        run,
        0x23,
        Change::RightRevoked {
            right: ANSWER_RIGHT,
            version: 2,
        },
    );
    store.owner_does(0x23, store.answer_right(vec![]));
    log(run, "revoked, confirmed at keeper and witness");
    drop(srv);

    store.restore(&env.path("server-store-at-4"));
    let mut srv = Srv::boot(&env, before);
    assert_eq!(srv.start_once(run), Err(Closed::Behind));
    assert_eq!(store.jo_may_ask(), Some(true));
    for (n, with_gate) in [(0x51, true), (0x53, false)] {
        let mut sim = SimAnswers { srv: &srv, jo };
        let answers = with_gate.then_some(&mut sim as &mut dyn spaces_store::Answers);
        let answered = store.channel_answer(n, answers);
        log(
            run,
            format!("before catch-up (gate asked: {with_gate}), open-channel answer: {answered:?}"),
        );
        assert!(
            matches!(answered, Err(spaces_store::Error::Unconfirmed)),
            "a restored store answered on a revoked right before catch-up: {answered:?}"
        );
    }

    assert_eq!(srv.open(run), Ok(()));
    assert!(!srv.gate.state().rights.contains_key(&ANSWER_RIGHT));
    for (n, with_gate) in [(0x52, true), (0x54, false)] {
        let mut sim = SimAnswers { srv: &srv, jo };
        let answers = with_gate.then_some(&mut sim as &mut dyn spaces_store::Answers);
        let answered = store.channel_answer(n, answers);
        log(
            run,
            format!("after catch-up (gate asked: {with_gate}), open-channel answer: {answered:?}"),
        );
        assert!(
            matches!(answered, Err(spaces_store::Error::Unconfirmed)),
            "a restored store answered on a revoked right after catch-up: {answered:?}"
        );
    }
    env.evidence(run, &srv);
}
