use super::{Error::Destination, Result};
use std::{fmt, net::IpAddr, str::FromStr};

/// These classifications describe review requirements, never permission to dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressPolicy {
    Resolve,
    Public,
    ConfirmPrivate,
    SameMachine,
}

/// A strict subset of HTTPS origins. The host includes brackets for IPv6.
#[derive(Clone, PartialEq, Eq)]
pub struct Origin {
    host: String,
    port: u16,
    literal: Option<IpAddr>,
    policy: AddressPolicy,
}

impl fmt::Debug for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Origin([redacted])")
    }
}

impl Origin {
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn policy(&self) -> AddressPolicy {
        self.policy
    }

    pub fn https(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }

    /// Apply independently to every candidate. DNS cannot opt into loopback.
    pub fn check_resolved(&self, ip: IpAddr) -> Result<AddressPolicy> {
        if let Some(literal) = self.literal {
            if literal != ip {
                return Err(Destination);
            }
            return Ok(self.policy);
        }
        match classify(ip)? {
            AddressPolicy::SameMachine => Err(Destination),
            policy => Ok(policy),
        }
    }
}

impl FromStr for Origin {
    type Err = super::Error;

    fn from_str(input: &str) -> Result<Self> {
        if input.len() > 267 || !input.is_ascii() {
            return Err(Destination);
        }
        let authority = input.strip_prefix("https://").ok_or(Destination)?;
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !authority.ends_with(']') => {
                (host, port.parse::<u16>().map_err(|_| Destination)?)
            }
            _ => (authority, 443),
        };
        if port == 0 {
            return Err(Destination);
        }
        let literal = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        {
            let ip = inner
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| Destination)?;
            if host != format!("[{ip}]") {
                return Err(Destination);
            }
            Some(IpAddr::V6(ip))
        } else if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            Some(IpAddr::V4(ip))
        } else {
            validate_dns(host)?;
            None
        };
        let policy = literal
            .map(classify)
            .transpose()?
            .unwrap_or(AddressPolicy::Resolve);
        let origin = Self {
            host: host.into(),
            port,
            literal,
            policy,
        };
        // Excludes explicit default ports, signs and leading zeroes.
        if origin.https() != input {
            return Err(Destination);
        }
        Ok(origin)
    }
}

fn validate_dns(host: &str) -> Result<()> {
    // Avoid alternate IP spellings, search suffixes and Unicode display ambiguity.
    let (_, last) = host.rsplit_once('.').ok_or(Destination)?;
    if host.len() > 253
        || !last.bytes().any(|c| c.is_ascii_lowercase())
        || last.starts_with("0x")
        || last == "localhost"
        || matches!(
            host,
            "metadata.google.internal"
                | "metadata.goog"
                | "instance-data.ec2.internal"
                | "metadata.azure.internal"
        )
    {
        return Err(Destination);
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || label.starts_with("xn--")
            || !label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err(Destination);
        }
    }
    Ok(())
}

fn classify(ip: IpAddr) -> Result<AddressPolicy> {
    use AddressPolicy::*;
    if ip.is_loopback() {
        return Ok(SameMachine);
    }
    match ip {
        IpAddr::V4(v4) => match v4.octets() {
            [0 | 224..=255, ..]
            | [169, 254, ..]
            | [100, 100, 100, 200]
            | [168, 63, 129, 16]
            | [192, 0, 0, _] => Err(Destination),
            [100, 64..=127, ..] => Ok(ConfirmPrivate),
            _ if v4.is_private() => Ok(ConfirmPrivate),
            _ => Ok(Public),
        },
        IpAddr::V6(v6) => match v6.segments() {
            [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] | [0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254] => {
                Err(Destination)
            }
            [0xfc00..=0xfdff, ..] => Ok(ConfirmPrivate),
            // Allow native global unicast only, excluding transition tunnels.
            [0x2002, ..] | [0x2001, 0, ..] => Err(Destination),
            [0x2000..=0x3fff, ..] => Ok(Public),
            _ => Err(Destination),
        },
    }
}
