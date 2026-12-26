//! Only the desktop executable consumes pre-provisioned software keys.
use crate::{object, paths::check, Result, STORAGE};
use mousse_net_core::identity::SoftwareKey;
use mousse_spaces_client::{Endpoint, Enrollment, PrivateServer, Profile, PublicKey};
use serde::Deserialize;
use std::{collections::HashSet, fs::File, io::Read, net::SocketAddr, path::Path};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Config {
    version: u32,
    profile_id: String,
    /// A private server, all three or none. Without any the profile holds
    /// only hosted Groups and needs `plusIssuers`.
    #[serde(default)]
    address: Option<SocketAddr>,
    #[serde(default)]
    server_key: Option<String>,
    #[serde(default)]
    spki: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    /// Further private servers, each trusted on its own.
    #[serde(default)]
    servers: Vec<Further>,
    /// Test and debug builds only: a DER root certificate for hosted nodes
    /// in place of the public WebPKI roots. A release build refuses it.
    #[serde(default)]
    hosted_roots: Option<String>,
    /// Pinned Mousse Plus issuer keys (65-byte SEC1 hex) that sign Space
    /// passes, provisioned like the server CA. Required for hosted Groups.
    #[serde(default)]
    plus_issuers: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Further {
    address: SocketAddr,
    server_key: String,
    spki: String,
    /// Its CA certificate, a DER file next to `profile.json`.
    ca: String,
    #[serde(default)]
    groups: Vec<String>,
}

/// A plain name of a file in the profile directory.
fn plain(name: &str) -> Result<&str> {
    if name.is_empty() || name.contains(['/', '\\', ':']) || name.starts_with('.') {
        return Err(STORAGE);
    }
    Ok(name)
}

/// One trusted private server and the Groups provisioned on it.
fn server(
    root: &Path,
    address: SocketAddr,
    server_key: &str,
    spki: &str,
    ca: &str,
    groups: &[String],
) -> Result<PrivateServer> {
    if address.ip().is_unspecified() || address.port() == 0 {
        return Err(STORAGE);
    }
    let server = PublicKey::from_sec1(&fixed::<65>(server_key).map_err(|_| STORAGE)?)
        .map_err(|_| STORAGE)?;
    let endpoint = Endpoint::pinned(
        address,
        read(&root.join(ca))?,
        fixed(spki).map_err(|_| STORAGE)?,
        server,
    );
    let mut enrollments = Vec::new();
    for name in groups {
        let group = fixed(name).map_err(|_| STORAGE)?;
        let signer = key(&root.join(format!("{name}.key")))?;
        enrollments.push(Enrollment {
            group,
            signer: Box::new(signer),
        });
    }
    Ok(PrivateServer {
        endpoint,
        enrollments,
    })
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
    let mut servers = match (config.address, &config.server_key, &config.spki) {
        (Some(address), Some(key), Some(spki)) => {
            vec![server(&root, address, key, spki, "ca.der", &config.groups)?]
        }
        (None, None, None) if config.groups.is_empty() => Vec::new(),
        _ => return Err(STORAGE),
    };
    for s in &config.servers {
        let ca = plain(&s.ca)?;
        servers.push(server(
            &root,
            s.address,
            &s.server_key,
            &s.spki,
            ca,
            &s.groups,
        )?);
    }
    // One key file belongs to one Group on one server.
    let mut named = HashSet::new();
    let further = config.servers.iter().flat_map(|s| &s.groups);
    if !config.groups.iter().chain(further).all(|g| named.insert(g)) {
        return Err(STORAGE);
    }
    let private = !servers.is_empty();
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
        Some(name) => Some(vec![read(&root.join(plain(name)?))?]),
        None => None,
    };
    let mut opened = Profile::open_servers(&root, profile, servers).map_err(|e| e.code())?;
    opened.set_hosted_roots(roots);
    opened.set_plus_issuers(issuers);
    // Neither a private server nor Plus issuers: nothing could ever work.
    if !private && !opened.has_plus_issuers() {
        return Err(STORAGE);
    }
    Ok(opened)
}
