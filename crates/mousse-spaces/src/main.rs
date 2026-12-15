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

fn material(path: &str) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(65_537).read_to_end(&mut data)?;
    if data.is_empty() || data.len() > 65_536 {
        return Err("invalid_tls_material".into());
    }
    Ok(data)
}

fn run(args: &[&str]) -> Result<()> {
    match args {
        ["serve", root, addr, cert, tls_key, signing, creator] => {
            let store = Service::open(*root)?;
            let signing = load(signing)?;
            let creator = public(creator)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .max_blocking_threads(2)
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let server = mousse_spaces::Server::bind(
                    addr.parse()?,
                    store,
                    material(cert)?,
                    material(tls_key)?,
                    signing,
                    creator,
                )
                .await?;
                eprintln!(
                    "Listening on {} (TLS loopback). Local storage encryption is unverified.",
                    server.address()?
                );
                server.run(std::future::pending()).await?;
                Ok::<(), Box<dyn std::error::Error>>(())
            })?;
        }
        ["serve", ..] => return Err(HELP.into()),
        ["op"] => println!("{}", hex::encode(random_id()?)),
        ["keygen", path] => keygen(path)?,
        ["--help"] | ["-h"] => println!("{HELP}"),
        [root, path, rest @ ..] => {
            let key = load(path)?;
            eprintln!("Local storage encryption is unverified.");
            let mut service = Service::open(*root)?;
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
