use groups_log::durable::SqliteKeeper;
use groups_log::keeper::KeeperError;
use groups_log::net::Genesis;
use mousse_keeper::{Held, Open, Server, Service};
use mousse_net_core::identity::{PublicKey, SoftwareKey};
use std::{
    env,
    fs::File,
    io::{Read, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};
use zeroize::Zeroizing;

const HELP: &str = "Serves the access logs of Groups to one Spaces server. Provision ROOT as a durable private directory, in a failure domain apart from that server.
mousse-keeper keygen NEW_KEY_FILE
mousse-keeper serve ROOT ADDR CERT_DER KEY_PKCS8 KEEPER_KEY ALLOWED_SERVER_PUBLIC_HEX

  ADDR: IP:PORT to listen on.
  CERT_DER: DER certificates, leaf first. KEY_PKCS8: the leaf's key, DER.
  KEEPER_KEY: the 32-byte key file receipts and head proofs are signed with (see keygen).
  ALLOWED_SERVER_PUBLIC_HEX: the SEC1 public key of the one server that may connect.
Each Group's log is ROOT/GROUP_ID.keeper, created on the server's first request.";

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
    let addr: SocketAddr = addr.parse()?;
    let cert = std::fs::read(cert)?;
    let pkcs8 = Zeroizing::new(std::fs::read(tls_key)?);
    let key = load(keeper_key)?;
    let allowed = public(allowed)?;
    let public = key.public_key();
    let open: Open = Arc::new(
        move |g: &Genesis| -> std::result::Result<Held, KeeperError> {
            let path = root.join(format!("{}.keeper", hex::encode(g.group)));
            let keeper = SqliteKeeper::open(
                &path,
                key.clone(),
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
            Service::new(public, allowed, open),
        )
        .await?;
        eprintln!("mousse-keeper listening on {}", server.address()?);
        println!("{}", hex::encode(public.as_bytes()));
        server.run(std::future::pending()).await
    })?;
    Ok(())
}

fn run(args: &[&str]) -> Result<()> {
    match args {
        ["keygen", path] => keygen(path),
        ["serve", root, addr, cert, tls_key, keeper_key, allowed] => {
            serve(root, addr, cert, tls_key, keeper_key, allowed)
        }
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
