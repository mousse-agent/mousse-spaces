use mousse_spaces::Server;
use spaces_core::{Command, Id, PublicKey, Selection, MAX_BOTS, MAX_PEOPLE};
use spaces_store::{random_id, Service, SoftwareKey};
use std::{
    env,
    fs::File,
    io::{Read, Write},
    process::ExitCode,
};
use zeroize::Zeroizing;

const HELP: &str = "Local operator CLI. Provision ROOT as a durable private directory on encrypted local storage before use.
mousse-spaces op
mousse-spaces keygen NEW_KEY_FILE
mousse-spaces serve ROOT LOOPBACK_IP:PORT CERT_DER KEY_PKCS8 SERVER_KEY CREATOR_PUBLIC_HEX
mousse-spaces serve-public ROOT BIND_IP:PORT PUBLIC_HOST CERT_DER KEY_PKCS8 SERVER_KEY CREATOR_PUBLIC_HEX

For CREATOR_PUBLIC_HEX, pass @CREATOR_FILE instead to pair a creator with a code.
If CREATOR_FILE holds a paired key, it is used. Otherwise the server writes a
one-use setup link and code to the private file CREATOR_FILE.code and saves
the confirmed creator key to CREATOR_FILE. Deliver the code privately.
mousse-spaces serve --managed MANAGED_ROOT LOOPBACK_IP:PORT CERT_DER KEY_PKCS8 SERVER_KEY ISSUER_KEYS ASSIGNMENTS NODE_ID_HEX BOOT_ID_HEX [ADMIN_SOCKET]
mousse-spaces serve-public --managed MANAGED_ROOT BIND_IP:PORT PUBLIC_HOST CERT_DER KEY_PKCS8 SERVER_KEY ISSUER_KEYS ASSIGNMENTS NODE_ID_HEX BOOT_ID_HEX [ADMIN_SOCKET]
  ISSUER_KEYS and ASSIGNMENTS are sealed: a 'FORMAT v1 COUNT' header, the entries, then 'end SHA256' (see README).
  ISSUER_KEYS: one issuer public key per line (SEC1 hex). Accepts only Mousse Plus Space passes.
  ADMIN_SOCKET: owner-only local admin endpoint for staging (a Unix socket path in a private directory, or \\\\.\\pipe\\NAME on Windows).
  ASSIGNMENTS: one per line: SPACE_ID EPOCH LEASE_UNTIL_MS POLICY_VERSION MEMBERS BYTES HISTORY_DAYS full|read_only
mousse-spaces ROOT KEY_FILE create OP GROUP_NAME DISPLAY
mousse-spaces ROOT KEY_FILE GROUP_ID show
mousse-spaces ROOT KEY_FILE GROUP_ID device MEMBER_ID  (owner only)
mousse-spaces ROOT KEY_FILE GROUP_ID info CHANNEL_ID
mousse-spaces ROOT KEY_FILE GROUP_ID apply OP REVISION ACTION...

Actions
  member DISPLAY PUBLIC_KEY | admin DISPLAY PUBLIC_KEY | bot NAME PUBLIC_KEY
  channel NAME MEMBERS BOTS | update CHANNEL_ID NAME MEMBERS BOTS
  remove MEMBER_ID | disable BOT_ID | revoke DEVICE_ID
  rename GROUP_NAME | allow-channels true|false

Use comma-separated IDs or - for an empty list. Include yourself in MEMBERS.";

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

fn id(raw: &str) -> Result<Id> {
    let mut value = [0; 16];
    if raw.bytes().any(|c| c.is_ascii_uppercase()) {
        return Err("invalid_id".into());
    }
    hex::decode_to_slice(raw, &mut value).map_err(|_| "invalid_id")?;
    Ok(value)
}

fn public(raw: &str) -> Result<PublicKey> {
    let mut bytes = [0; 65];
    hex::decode_to_slice(raw, &mut bytes).map_err(|_| "invalid_key")?;
    PublicKey::from_sec1(&bytes).map_err(|_| "invalid_key".into())
}

fn list(raw: &str, max: usize) -> Result<Vec<Id>> {
    if raw == "-" {
        return Ok(Vec::new());
    }
    if raw.split(',').count() > max {
        return Err("limit".into());
    }
    raw.split(',').map(id).collect()
}

fn action(args: &[&str]) -> Result<Command> {
    let selection = |name: &str, members: &str, bots: &str| -> Result<Selection> {
        Ok(Selection {
            name: name.into(),
            members: list(members, MAX_PEOPLE)?,
            bots: list(bots, MAX_BOTS)?,
        })
    };
    Ok(match args {
        ["member" | "admin", display, key] => Command::Admit {
            display: display.to_string(),
            key: public(key)?,
            admin: args[0] == "admin",
        },
        ["bot", name, key] => Command::RegisterBot {
            name: name.to_string(),
            key: public(key)?,
        },
        ["channel", name, members, bots] => Command::Create(selection(name, members, bots)?),
        ["update", channel, name, members, bots] => {
            Command::Update(id(channel)?, selection(name, members, bots)?)
        }
        ["remove", target] => Command::RemoveMember(id(target)?),
        ["disable", target] => Command::RemoveBot(id(target)?),
        ["revoke", target] => Command::RevokeDevice(id(target)?),
        ["rename", name] => Command::Rename(name.to_string()),
        ["allow-channels", value] => Command::AllowChannelCreation(value.parse()?),
        _ => return Err(HELP.into()),
    })
}

fn private_file(path: &str, data: &[u8]) -> std::io::Result<()> {
    let mut options = File::options();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

/// Write a new private file and move it over any stale one.
fn replace_private_file(path: &str, data: &[u8]) -> std::io::Result<()> {
    let staged = format!("{path}.tmp");
    let _ = std::fs::remove_file(&staged);
    private_file(&staged, data)?;
    std::fs::rename(&staged, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&staged);
    })
}

fn material(path: &str) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(65_537).read_to_end(&mut data)?;
    if data.is_empty() || data.len() > 65_536 {
        return Err("invalid_tls_material".into());
    }
    Ok(data)
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .enable_all()
        .build()?)
}

fn run(args: &[&str]) -> Result<()> {
    match args {
        ["serve", "--managed", root, addr, cert, tls_key, signing, issuers, assignments, node, boot, admin @ ..]
            if admin.len() <= 1 =>
        {
            serve_managed(
                root,
                addr,
                None,
                cert,
                tls_key,
                signing,
                issuers,
                assignments,
                node,
                boot,
                admin.first().copied(),
            )?
        }
        ["serve-public", "--managed", root, addr, host, cert, tls_key, signing, issuers, assignments, node, boot, admin @ ..]
            if admin.len() <= 1 =>
        {
            let host = Some(*host);
            serve_managed(
                root,
                addr,
                host,
                cert,
                tls_key,
                signing,
                issuers,
                assignments,
                node,
                boot,
                admin.first().copied(),
            )?
        }
        // `--managed` is reserved: a managed call with the wrong argument
        // count is a usage error, never a standalone listener.
        ["serve" | "serve-public", rest @ ..] if rest.contains(&"--managed") => {
            return Err(HELP.into())
        }
        ["serve", root, addr, cert, tls_key, signing, creator] => {
            serve(root, addr, None, cert, tls_key, signing, creator)?
        }
        ["serve-public", root, addr, host, cert, tls_key, signing, creator] => {
            serve(root, addr, Some(host), cert, tls_key, signing, creator)?
        }
        ["serve" | "serve-public", ..] => return Err(HELP.into()),
        ["op"] => println!("{}", hex::encode(random_id()?)),
        ["keygen", path] => keygen(path)?,
        ["--help"] | ["-h"] => println!("{HELP}"),
        [root, path, rest @ ..] => {
            let key = load(path)?;
            eprintln!("Local storage encryption is unverified.");
            let mut service = Service::open(root)?;
            match rest {
                ["create", op, name, display] => {
                    let c = service.create(&key, id(op)?, name, display)?;
                    println!(
                        "{} {} {} 1",
                        hex::encode(c.group),
                        hex::encode(c.owner),
                        hex::encode(c.general)
                    );
                }
                [group, "show"] => {
                    let view = service.session(id(group)?, &key)?.view()?;
                    println!("revision {}", view.revision);
                    if let Some(roster) = view.people {
                        println!(
                            "group {} me {} device {}",
                            roster.name,
                            hex::encode(roster.me),
                            hex::encode(roster.device)
                        );
                        for m in roster.members {
                            println!("{} {} {}", m.role, hex::encode(m.id), m.name);
                        }
                        for b in roster.bots {
                            println!(
                                "bot {} {} owner {}",
                                hex::encode(b.id),
                                b.name,
                                hex::encode(b.owner)
                            );
                        }
                    }
                    for c in view.channels {
                        println!("channel {} {}", hex::encode(c.id), c.name);
                    }
                }
                [group, "device", member] => {
                    let (device, revision) = service
                        .session(id(group)?, &key)?
                        .member_device(id(member)?)?;
                    println!("{} {}", hex::encode(device), revision);
                }
                [group, "info", channel] => {
                    let info = service.session(id(group)?, &key)?.info(id(channel)?)?;
                    println!(
                        "revision {} name {} manage {}",
                        info.revision, info.selection.name, info.can_manage
                    );
                    for member in info.selection.members {
                        println!("member {}", hex::encode(member));
                    }
                    for bot in info.selection.bots {
                        println!("bot {}", hex::encode(bot));
                    }
                }
                [group, "apply", op, revision, verb @ ..] => {
                    let receipt = service.session(id(group)?, &key)?.apply(
                        id(op)?,
                        revision.parse()?,
                        action(verb)?,
                    )?;
                    println!("{} {}", hex::encode(receipt.id), receipt.revision);
                }
                _ => return Err(HELP.into()),
            }
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn serve_managed(
    root: &str,
    addr: &str,
    host: Option<&str>,
    cert: &str,
    tls_key: &str,
    signing: &str,
    issuer_file: &str,
    assignment_file: &str,
    node: &str,
    boot: &str,
    admin: Option<&str>,
) -> Result<()> {
    let mut node_id = [0; 32];
    hex::decode_to_slice(node, &mut node_id).map_err(|_| "invalid_id")?;
    let live = mousse_spaces::Assignments::default();
    live.load_file(assignment_file.as_ref())
        .map_err(|_| "invalid_assignments")?;
    let issuers = mousse_spaces::Issuers::default();
    issuers
        .load_file(issuer_file.as_ref())
        .map_err(|_| "invalid_issuer_keys")?;
    let auto_bind_devices = matches!(
        env::var("MOUSSE_SPACES_AUTO_BIND_DEVICES")
            .ok()
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true")
    );
    let managed = mousse_spaces::Managed {
        store: spaces_store::ManagedStore::open(root)?,
        issuers,
        denials: Default::default(),
        assignments: live.clone(),
        node_id,
        boot_id: id(boot)?,
        auto_bind_devices,
    };
    let signing = load(signing)?;
    let live_issuers = managed.issuers.clone();
    runtime()?.block_on(async {
        // Pick up rotated issuer keys while serving.
        let _issuers = mousse_spaces::watch_issuers(
            live_issuers,
            issuer_file.into(),
            std::time::Duration::from_secs(2),
        );
        // Pick up renewals and revocations while serving.
        let _watch = mousse_spaces::watch_assignments(
            live,
            assignment_file.into(),
            std::time::Duration::from_secs(2),
        );
        let (cert, tls_key) = (material(cert)?, material(tls_key)?);
        let addr = addr.parse()?;
        let server = match host {
            None => Server::bind_managed(addr, managed, cert, tls_key, signing).await?,
            Some(host) => {
                Server::bind_public_managed(addr, host, managed, cert, tls_key, signing).await?
            }
        };
        let scope = if host.is_some() { "public" } else { "loopback" };
        eprintln!("Listening on {} (TLS {scope}, managed).", server.address()?);
        let _admin = match admin {
            Some(path) => {
                let listener = server
                    .admin()
                    .await
                    .ok_or("not_managed")?
                    .bind(path.as_ref())?;
                eprintln!("Admin socket at {path}.");
                Some(tokio::spawn(listener.run(std::future::pending())))
            }
            None => None,
        };
        server.run(std::future::pending()).await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    Ok(())
}

fn serve(
    root: &str,
    addr: &str,
    host: Option<&str>,
    cert: &str,
    tls_key: &str,
    signing: &str,
    creator: &str,
) -> Result<()> {
    let store = Service::open(root)?;
    let signing = load(signing)?;
    let (creator, pair) = match creator.strip_prefix('@') {
        None => (Some(public(creator)?), None),
        Some(path) => match std::fs::read_to_string(path) {
            Ok(saved) => (Some(public(saved.trim())?), None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, Some(path.to_owned())),
            Err(e) => return Err(e.into()),
        },
    };
    runtime()?.block_on(async {
        let (cert, tls_key) = (material(cert)?, material(tls_key)?);
        let server = match host {
            None => Server::bind(addr.parse()?, store, cert, tls_key, signing, creator).await?,
            Some(host) => {
                Server::bind_public(addr.parse()?, host, store, cert, tls_key, signing, creator)
                    .await?
            }
        };
        let scope = if host.is_some() { "public" } else { "loopback" };
        eprintln!(
            "Listening on {} (TLS {scope}). Local storage encryption is unverified.",
            server.address()?
        );
        if let Some(path) = pair {
            let saved = path.clone();
            let issued = server
                .issue_creator_code(Box::new(move |key| {
                    private_file(&saved, hex::encode(key.as_bytes()).as_bytes())?;
                    let _ = std::fs::remove_file(format!("{saved}.code"));
                    Ok(())
                }))
                .await?;
            let text = Zeroizing::new(format!("{}\n{}\n", issued.link, &*issued.code));
            replace_private_file(&format!("{path}.code"), text.as_bytes())?;
            eprintln!("Creator code written to {path}.code. It expires in ten minutes.");
        }
        server.run(std::future::pending()).await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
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
    #[test]
    fn a_stale_code_file_is_replaced_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("creator.code");
        let path = path.to_str().unwrap();
        std::fs::write(path, b"stale").unwrap();
        super::replace_private_file(path, b"fresh").unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"fresh");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
