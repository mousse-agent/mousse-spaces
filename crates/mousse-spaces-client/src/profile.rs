use crate::{object, Result, STORAGE};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::Connection;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use spaces_client::Endpoint;
use spaces_core::{Id, PublicKey};
use std::{fs::File, io::Read, net::SocketAddr, path::Path, time::Duration};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Config {
    version: u32,
    profile_id: String,
    address: SocketAddr,
    server_key: String,
    spki: String,
    groups: Vec<String>,
}

pub struct Enrollment {
    pub handle: String,
    pub group: Id,
    pub key: SoftwareKey,
}

pub struct Profile {
    pub endpoint: Endpoint,
    pub groups: Vec<Enrollment>,
    pub db: Connection,
}

pub fn fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(crate::INVALID);
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(s, &mut bytes).map_err(|_| crate::INVALID)?;
    Ok(bytes)
}

// The provisioner owns this directory and its ancestors. No untrusted writers.
fn check(path: &str, optional: bool, private: bool) -> Result<()> {
    let m = match Path::new(path).symlink_metadata() {
        Ok(m) => m,
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(STORAGE),
    };
    let expected_type = if path == "." { m.is_dir() } else { m.is_file() };
    if !expected_type {
        return Err(STORAGE);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (private && m.mode() & 0o077 != 0) || (m.is_file() && m.nlink() != 1) {
            return Err(STORAGE);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0
            || (m.is_file()
                && winapi_util::file::information(File::open(path).map_err(|_| STORAGE)?)
                    .map_err(|_| STORAGE)?
                    .number_of_links()
                    != 1)
        {
            return Err(STORAGE);
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

fn read(path: &str) -> Result<Vec<u8>> {
    check(path, false, false)?;
    let mut data = Vec::new();
    File::open(path)
        .and_then(|f| f.take(65_537).read_to_end(&mut data))
        .map_err(|_| STORAGE)?;
    if data.is_empty() || data.len() > 65_536 {
        return Err(STORAGE);
    }
    Ok(data)
}

fn key(name: &str) -> Result<SoftwareKey> {
    let path = format!("{name}.key");
    check(&path, false, true)?;
    let mut file = File::open(path).map_err(|_| STORAGE)?;
    if file.metadata().map_err(|_| STORAGE)?.len() != 32 {
        return Err(STORAGE);
    }
    let mut secret = Zeroizing::new([0; 32]);
    file.read_exact(&mut *secret).map_err(|_| STORAGE)?;
    SoftwareKey::from_secret_bytes(&secret).map_err(|_| STORAGE)
}

impl Profile {
    pub fn load() -> Result<Self> {
        check(".", false, true)?;
        let config: Config =
            object(std::str::from_utf8(&read("profile.json")?).map_err(|_| STORAGE)?)
                .map_err(|_| STORAGE)?;
        if config.version != 1
            || !config.address.ip().is_loopback()
            || config.address.port() == 0
            || !(1..=16).contains(&config.groups.len())
        {
            return Err(STORAGE);
        }
        let profile = fixed::<16>(&config.profile_id).map_err(|_| STORAGE)?;
        let server = PublicKey::from_sec1(&fixed::<65>(&config.server_key).map_err(|_| STORAGE)?)
            .map_err(|_| STORAGE)?;
        let endpoint = Endpoint {
            address: config.address,
            server,
            ca: read("ca.der")?,
            spki: fixed(&config.spki).map_err(|_| STORAGE)?,
        };
        let mut groups = Vec::new();
        for name in config.groups {
            let group = fixed(&name).map_err(|_| STORAGE)?;
            let key = key(&name)?;
            let digest = Sha256::new()
                .chain_update(b"spaces-profile-group-v1")
                .chain_update(profile)
                .chain_update(server.as_bytes())
                .chain_update(group)
                .chain_update(key.public_key().as_bytes())
                .finalize();
            groups.push(Enrollment {
                handle: hex::encode(&digest[..16]),
                group,
                key,
            });
        }
        groups.sort_by(|a, b| a.handle.cmp(&b.handle));
        if groups.windows(2).any(|w| w[0].handle == w[1].handle) {
            return Err(STORAGE);
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            check(&format!("client.sqlite{suffix}"), true, false)?;
        }
        let db = Connection::open("client.sqlite")?;
        db.busy_timeout(Duration::from_millis(250))?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
            PRAGMA synchronous=FULL;
            PRAGMA max_page_count=24576;
            PRAGMA locking_mode=EXCLUSIVE;
            BEGIN EXCLUSIVE;
            CREATE TABLE IF NOT EXISTS positions (
                scope TEXT NOT NULL, channel BLOB NOT NULL, head INTEGER NOT NULL,
                PRIMARY KEY(scope,channel)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS drafts (
                scope TEXT NOT NULL, client_id TEXT NOT NULL,
                channel BLOB NOT NULL CHECK(length(channel)=16),
                record BLOB NOT NULL CHECK(length(record)<18000),
                seq INTEGER CHECK(seq>0),
                PRIMARY KEY(scope,client_id)
            ) STRICT;
            COMMIT;",
        )?;
        Ok(Self {
            endpoint,
            groups,
            db,
        })
    }
}
