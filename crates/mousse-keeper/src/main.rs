use groups_log::durable::SqliteKeeper;
use groups_log::keeper::{Keeper, KeeperError};
use groups_log::net::Genesis;
use mousse_keeper::{Held, Open, Server, Service};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use std::{
    env,
    fs::File,
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};
use zeroize::Zeroizing;

const HELP: &str = "Serves the access logs of Groups to one Spaces server. Provision ROOT as a durable private directory, in a failure domain apart from that server.
mousse-keeper keygen NEW_KEY_FILE
mousse-keeper serve ROOT ADDR CERT_DER KEY_PKCS8 KEEPER_KEY ALLOWED_SERVER_PUBLIC_HEX
mousse-keeper import ROOT KEEPER_KEY WITNESS_FILE

  ADDR: IP:PORT to listen on.
  CERT_DER: DER certificates, leaf first. KEY_PKCS8: the leaf's key, DER.
  KEEPER_KEY: the 32-byte key file receipts and head proofs are signed with (see keygen).
  ALLOWED_SERVER_PUBLIC_HEX: the SEC1 public key of the one server that may connect.
Each Group's log is ROOT/GROUP_ID.keeper, created on the server's first request.

ROOT must not be, or be inside, a mousse-spaces data root: the keeper is a
second copy only if it fails and is restored apart from the server. Run the
witness from yet another restore domain than the keeper (another disk, host
and backup), or one restore can roll both back together.

After a keeper restore (the witness holds more than the keeper): the Spaces
server stays closed for that Group, because the witness disagrees. To recover,
stop the keeper, copy the Group's GROUP_ID.witness file (with its -wal and
-shm files, the witness stopped or from its backup) to this host, and run
import. It takes from that copy only the entries this keeper is missing,
each checked against this keeper's own signed receipts in order: a copy from
another keeper, with other history, or with anything changed is refused and
nothing is written. Then start the keeper again; the server reopens on its
next start. The copy needs no witness key and can't add anything the keeper
never signed.";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn keygen(path: &str) -> Result<()> {
    let mut bytes = Zeroizing::new([0; 32]);
    let key = loop {
        getrandom::fill(&mut *bytes).map_err(|_| "randomness_unavailable")?;
        if let Ok(key) = SoftwareKey::from_secret_bytes(&bytes) {
            break key;
        }
    };
    let mut options = File::options();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(&*bytes)?;
    file.sync_all()?;
    println!("{}", hex::encode(key.public_key().as_bytes()));
    Ok(())
}

fn load(path: &str) -> Result<SoftwareKey> {
    let mut file = File::open(path)?;
    if file.metadata()?.len() != 32 {
        return Err("invalid_key".into());
    }
    let mut bytes = Zeroizing::new([0; 32]);
    file.read_exact(&mut *bytes)?;
    SoftwareKey::from_secret_bytes(&bytes).map_err(|_| "invalid_key".into())
}

fn public(raw: &str) -> Result<PublicKey> {
    let mut bytes = [0; 65];
    hex::decode_to_slice(raw, &mut bytes).map_err(|_| "invalid_key")?;
    PublicKey::from_sec1(&bytes).map_err(|_| "invalid_key".into())
}

/// Whether `dir` holds a mousse-spaces store: its catalog, or a `spaces`
/// folder of Group files (`spaces/GROUP_ID/space.sqlite`).
fn holds_spaces(dir: &Path) -> bool {
    if dir.join("catalog.sqlite").exists() {
        return true;
    }
    let Ok(groups) = std::fs::read_dir(dir.join("spaces")) else {
        return false;
    };
    groups
        .flatten()
        .any(|g| g.path().join("space.sqlite").exists())
}

/// The mousse-spaces root that `root` is, or is inside, if any.
fn spaces_root(root: &Path) -> std::io::Result<Option<PathBuf>> {
    let root = root.canonicalize()?;
    Ok(root
        .ancestors()
        .find(|dir| holds_spaces(dir))
        .map(Path::to_path_buf))
}

fn serve(
    root: &str,
    addr: &str,
    cert: &str,
    tls_key: &str,
    keeper_key: &str,
    allowed: &str,
) -> Result<()> {
    let root = PathBuf::from(root);
    if !root.is_dir() {
        return Err("ROOT must be an existing directory".into());
    }
    if let Some(spaces) = spaces_root(&root)? {
        return Err(format!(
            "ROOT must be apart from the mousse-spaces data root {}",
            spaces.display()
        )
        .into());
    }
    let addr: SocketAddr = addr.parse()?;
    let cert = std::fs::read(cert)?;
    let pkcs8 = Zeroizing::new(std::fs::read(tls_key)?);
    let key = load(keeper_key)?;
    let allowed = public(allowed)?;
    let public = key.public_key();
    let signer = key.clone();
    let open: Open = Arc::new(
        move |g: &Genesis| -> std::result::Result<Held, KeeperError> {
            let path = root.join(format!("{}.keeper", hex::encode(g.group)));
            let keeper = SqliteKeeper::open(
                &path,
                signer.clone(),
                &g.owner,
                g.group,
                g.owner_stay,
                g.writer,
            )?;
            Ok(Held::Keeper(Box::new(keeper)))
        },
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let server = Server::bind(
            addr,
            &cert,
            pkcs8.to_vec(),
            Service::new(key, allowed, open),
        )
        .await?;
        eprintln!("mousse-keeper listening on {}", server.address()?);
        println!("{}", hex::encode(public.as_bytes()));
        server.run(std::future::pending()).await
    })?;
    Ok(())
}

/// Take a Group's confirmed entries this keeper lost from a copy of its
/// witness's file. See HELP.
fn import(root: &str, keeper_key: &str, witness_file: &str) -> Result<()> {
    let root = PathBuf::from(root);
    if !root.is_dir() {
        return Err("ROOT must be an existing directory".into());
    }
    let key = load(keeper_key)?;
    let g = groups_log::durable::file_genesis(Path::new(witness_file))
        .map_err(|_| "WITNESS_FILE is not a witness file")?;
    let path = root.join(format!("{}.keeper", hex::encode(g.group)));
    let mut keeper = SqliteKeeper::open(
        &path,
        key.clone(),
        &g.owner,
        g.group,
        g.owner_stay,
        g.writer,
    )
    .map_err(|e| format!("keeper log refused: {e}"))?;
    // Opened only to read what it holds: it signs nothing here, and a file
    // made for another keeper is refused.
    let witness = groups_log::durable::SqliteWitness::open(
        Path::new(witness_file),
        key,
        &keeper.public_key(),
        &g.owner,
        g.group,
        g.owner_stay,
        g.writer,
    )
    .map_err(|e| format!("witness file refused: {e}"))?;
    let before = keeper.since(0).map_err(|e| e.to_string())?.len();
    keeper
        .catch_up_from(&witness)
        .map_err(|e| format!("import refused, nothing written: {e}"))?;
    let after = keeper.since(0).map_err(|e| e.to_string())?.len();
    println!(
        "group {} imported {} entries; keeper holds {}",
        hex::encode(g.group),
        after - before,
        after
    );
    Ok(())
}

fn run(args: &[&str]) -> Result<()> {
    match args {
        ["keygen", path] => keygen(path),
        ["serve", root, addr, cert, tls_key, keeper_key, allowed] => {
            serve(root, addr, cert, tls_key, keeper_key, allowed)
        }
        ["import", root, keeper_key, witness_file] => import(root, keeper_key, witness_file),
        _ => Err(HELP.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::spaces_root;
    use std::fs;

    mod import {
        use super::super::import;
        use groups_log::durable::{SqliteKeeper, SqliteWitness};
        use groups_log::entry::{Change, Entry};
        use groups_log::fold::AccessState;
        use groups_log::keeper::{Keeper, MemoryKeeper, Receipt};
        use groups_log::witness::Witness;
        use groups_log::{DeviceId, Stay};
        use mousse_net_core::identity::SoftwareKey;
        use std::path::Path;

        const G: [u8; 16] = [9; 16];
        const ANA: Stay = [1; 16];
        const SERVER: DeviceId = [60; 32];

        fn key(n: u8) -> SoftwareKey {
            SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
        }

        fn genesis() -> AccessState {
            AccessState::genesis(G, &key(1).public_key(), ANA, SERVER)
        }

        /// Two entries keeper `k` confirms, adding `first` then `second`.
        fn history(k: u8, first: u8, second: u8) -> Vec<(Entry, Receipt)> {
            let mut mem = MemoryKeeper::new(key(k), genesis());
            [first, second]
                .into_iter()
                .map(|n| {
                    let e = Entry::sign(
                        &key(1),
                        G,
                        [n; 16],
                        mem.state().seen(),
                        Change::Member {
                            stay: [n; 16],
                            present: true,
                        },
                    );
                    let r = mem.append(&e, 1).unwrap();
                    (e, r)
                })
                .collect()
        }

        fn witness(path: &Path, keeper: u8, held: &[(Entry, Receipt)]) {
            let mut w = SqliteWitness::open(
                path,
                key(97),
                &key(keeper).public_key(),
                &key(1).public_key(),
                G,
                ANA,
                SERVER,
            )
            .unwrap();
            for (e, r) in held {
                w.acknowledge(e, r).unwrap();
            }
        }

        fn keeper(root: &Path) -> SqliteKeeper {
            SqliteKeeper::open(
                &root.join(format!("{}.keeper", hex::encode(G))),
                key(99),
                &key(1).public_key(),
                G,
                ANA,
                SERVER,
            )
            .unwrap()
        }

        /// A keeper restored with only the first entry, and its key file.
        fn restored(dir: &Path, name: &str, first: &(Entry, Receipt)) -> (String, String) {
            let root = dir.join(name);
            std::fs::create_dir_all(&root).unwrap();
            let mut k = keeper(&root);
            assert_eq!(k.append(&first.0, 1).unwrap(), first.1);
            let key_file = dir.join(format!("{name}.key"));
            std::fs::write(&key_file, [99; 32]).unwrap();
            (
                root.to_str().unwrap().into(),
                key_file.to_str().unwrap().into(),
            )
        }

        #[test]
        fn it_takes_only_what_the_keeper_lost_and_signed() {
            let dir = tempfile::tempdir().unwrap();
            let ours = history(99, 2, 3);
            let file = dir.path().join("w.witness");
            witness(&file, 99, &ours);
            let (root, key_file) = restored(dir.path(), "ok", &ours[0]);
            import(&root, &key_file, file.to_str().unwrap()).unwrap();
            assert_eq!(keeper(Path::new(&root)).since(0).unwrap(), ours);
            // Again: nothing more to take.
            import(&root, &key_file, file.to_str().unwrap()).unwrap();
            assert_eq!(keeper(Path::new(&root)).since(0).unwrap().len(), 2);
        }

        #[test]
        fn another_keepers_or_another_historys_copy_is_refused_and_nothing_written() {
            let dir = tempfile::tempdir().unwrap();
            let ours = history(99, 2, 3);
            // Made for another keeper.
            let foreign = dir.path().join("foreign.witness");
            witness(&foreign, 98, &history(98, 2, 3));
            let (root, key_file) = restored(dir.path(), "a", &ours[0]);
            assert!(import(&root, &key_file, foreign.to_str().unwrap()).is_err());
            assert_eq!(keeper(Path::new(&root)).since(0).unwrap().len(), 1);
            // This keeper's key, but another history from position 1.
            let forked = dir.path().join("forked.witness");
            witness(&forked, 99, &history(99, 4, 5));
            let (root, key_file) = restored(dir.path(), "b", &ours[0]);
            assert!(import(&root, &key_file, forked.to_str().unwrap()).is_err());
            assert_eq!(keeper(Path::new(&root)).since(0).unwrap(), ours[..1]);
            // Not a witness file at all.
            let junk = dir.path().join("junk");
            std::fs::write(&junk, b"junk").unwrap();
            assert!(import(&root, &key_file, junk.to_str().unwrap()).is_err());
        }
    }

    #[test]
    fn a_root_in_or_at_a_spaces_root_is_found() {
        let base = std::env::temp_dir().join(format!("mousse-keeper-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let apart = base.join("keeper");
        let spaces = base.join("spaces-data");
        let group = spaces.join("spaces").join("00");
        fs::create_dir_all(&apart).unwrap();
        fs::create_dir_all(&group).unwrap();
        let inside = spaces.join("keeper");
        fs::create_dir_all(&inside).unwrap();
        // An empty spaces folder is no store yet.
        assert_eq!(spaces_root(&inside).unwrap(), None);
        // A Group file marks the root, as does a catalog.
        fs::write(group.join("space.sqlite"), b"").unwrap();
        let found = Some(spaces.canonicalize().unwrap());
        assert_eq!(spaces_root(&spaces).unwrap(), found);
        assert_eq!(spaces_root(&inside).unwrap(), found);
        assert_eq!(spaces_root(&apart).unwrap(), None);
        fs::remove_file(group.join("space.sqlite")).unwrap();
        fs::write(spaces.join("catalog.sqlite"), b"").unwrap();
        assert_eq!(spaces_root(&inside).unwrap(), found);
        fs::remove_dir_all(&base).unwrap();
    }
}
