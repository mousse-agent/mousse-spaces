//! Only the desktop executable consumes pre-provisioned software keys.
use crate::{object, paths::check, Result, STORAGE};
use mousse_net_core::identity::SoftwareKey;
use mousse_spaces_client::{Endpoint, Enrollment, Profile, PublicKey};
use serde::Deserialize;
use std::{fs::File, io::Read, net::SocketAddr, path::Path};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Config {
    version: u32,
    profile_id: String,
    /// The private server, all three or none. Without one the profile holds
    /// only hosted Groups and needs `plusIssuers`.
    #[serde(default)]
    address: Option<SocketAddr>,
    #[serde(default)]
    server_key: Option<String>,
    #[serde(default)]
    spki: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    /// Test and debug builds only: a DER root certificate for hosted nodes
    /// in place of the public WebPKI roots. A release build refuses it.
    #[serde(default)]
    hosted_roots: Option<String>,
    /// Pinned Mousse Plus issuer keys (65-byte SEC1 hex) that sign Space
    /// passes, provisioned like the server CA. Required for hosted Groups.
    #[serde(default)]
    plus_issuers: Vec<String>,
}

fn fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(crate::INVALID);
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(s, &mut bytes).map_err(|_| crate::INVALID)?;
    Ok(bytes)
}

fn read(path: &Path) -> Result<Vec<u8>> {
    check(path, false, false, false)?;
    let mut data = Vec::new();
    File::open(path)
        .and_then(|f| f.take(65_537).read_to_end(&mut data))
        .map_err(|_| STORAGE)?;
    if data.is_empty() || data.len() > 65_536 {
        return Err(STORAGE);
    }
    Ok(data)
}

fn key(path: &Path) -> Result<SoftwareKey> {
    check(path, false, false, true)?;
    let mut file = File::open(path).map_err(|_| STORAGE)?;
    if file.metadata().map_err(|_| STORAGE)?.len() != 32 {
        return Err(STORAGE);
    }
    let mut secret = Zeroizing::new([0; 32]);
    file.read_exact(&mut *secret).map_err(|_| STORAGE)?;
    SoftwareKey::from_secret_bytes(&secret).map_err(|_| STORAGE)
}

pub fn load() -> Result<Profile> {
    let root = std::env::current_dir().map_err(|_| STORAGE)?;
    check(&root, true, false, true)?;
    let config: Config =
        object(std::str::from_utf8(&read(&root.join("profile.json"))?).map_err(|_| STORAGE)?)
            .map_err(|_| STORAGE)?;
    if config.version != 1 {
        return Err(STORAGE);
    }
    let profile = fixed::<16>(&config.profile_id).map_err(|_| STORAGE)?;
    let private = match (config.address, &config.server_key, &config.spki) {
        (Some(address), Some(server_key), Some(spki)) => {
            if address.ip().is_unspecified()
                || address.port() == 0
                || !(1..=16).contains(&config.groups.len())
            {
                return Err(STORAGE);
            }
            let server = PublicKey::from_sec1(&fixed::<65>(server_key).map_err(|_| STORAGE)?)
                .map_err(|_| STORAGE)?;
            let endpoint = Endpoint::pinned(
                address,
                read(&root.join("ca.der"))?,
                fixed(spki).map_err(|_| STORAGE)?,
                server,
            );
            let mut enrolled = Vec::new();
            for name in &config.groups {
                let group = fixed(name).map_err(|_| STORAGE)?;
                let signer = key(&root.join(format!("{name}.key")))?;
                enrolled.push(Enrollment {
                    group,
                    signer: Box::new(signer),
                });
            }
            Some((endpoint, enrolled))
        }
        (None, None, None) if config.groups.is_empty() => None,
        _ => return Err(STORAGE),
    };
    if config.plus_issuers.len() > 8 {
        return Err(STORAGE);
    }
    let issuers = config
        .plus_issuers
        .iter()
        .map(|k| PublicKey::from_sec1(&fixed::<65>(k).map_err(|_| STORAGE)?).map_err(|_| STORAGE))
        .collect::<Result<Vec<_>>>()?;
    #[cfg(not(any(test, debug_assertions)))]
    if config.hosted_roots.is_some() {
        return Err(STORAGE);
    }
    let roots = match &config.hosted_roots {
        Some(name)
            if !name.is_empty() && !name.contains(['/', '\\', ':']) && !name.starts_with('.') =>
        {
            Some(vec![read(&root.join(name))?])
        }
        Some(_) => return Err(STORAGE),
        None => None,
    };
    let mut opened = match private {
        Some((endpoint, enrolled)) => Profile::open(&root, profile, endpoint, enrolled),
        None => Profile::open_hosted(&root, profile),
    }
    .map_err(|e| e.code())?;
    opened.set_hosted_roots(roots);
    opened.set_plus_issuers(issuers);
    // Neither a private server nor Plus issuers: nothing could ever work.
    if config.address.is_none() && !opened.has_plus_issuers() {
        return Err(STORAGE);
    }
    Ok(opened)
}
