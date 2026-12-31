//! `groups.account`: account devices on standalone servers
//! (`docs/groups-account-devices-client.md`). Every action needs the
//! server's `account-devices` echo and answers `unsupported` without it.
//!
//! Failures are the reply's `error` code. Unlike every other operation,
//! these keep the server's named refusals (`issuer_suspended`,
//! `ticket_unknown`, `current_list_needed`, `fresh_proof_invalid`,
//! `tag_key_mismatch`, `suspended`, `revoked`) and answer `handoff_needed`.
use super::{commands::token, connect_anew, object, Profile};
use crate::{
    profile::{destination, fixed, Home},
    Endpoint, Failure, Result, INVALID, STORAGE,
};
use data_encoding::BASE64URL_NOPAD;
use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::{Redeemed, RevokeAnswer};
use spaces_core::{
    wire::account::{
        ticket_hash, Issue, Plan, Redeem, Refresh, Register, Revocation, RevokeStatement,
    },
    Id,
};
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "kind")]
enum PlanInput {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "transfer")]
    Transfer {
        successor: String,
        acceptance: String,
    },
    #[serde(rename = "delete")]
    Delete,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "action")]
enum Request {
    #[serde(rename = "register", rename_all = "camelCase")]
    Register {
        group_id: String,
        tag: String,
        tag_key_id: String,
        binding: String,
        list: String,
        chain: Vec<String>,
    },
    #[serde(rename = "refresh", rename_all = "camelCase")]
    Refresh {
        group_id: String,
        list: String,
        chain: Vec<String>,
    },
    #[serde(rename = "issue", rename_all = "camelCase")]
    Issue {
        group_id: String,
        tag: String,
        ticket_id: String,
        secret: String,
    },
    #[serde(rename = "challenge", rename_all = "camelCase")]
    Challenge {
        operation_id: String,
        group: String,
        member: String,
        server: String,
        ticket_id: String,
    },
    #[serde(rename = "redeem", rename_all = "camelCase")]
    Redeem {
        operation_id: String,
        group: String,
        member: String,
        server: String,
        ticket_id: String,
        secret: String,
        list: String,
        chain: Vec<String>,
        binding: String,
        #[serde(default)]
        envelope: Option<String>,
    },
    #[serde(rename = "remove", rename_all = "camelCase")]
    Remove { group_id: String, tag: String },
    #[serde(rename = "signout.check", rename_all = "camelCase")]
    SignoutCheck { group_id: String, plan: PlanInput },
    #[serde(rename = "signout.revoke", rename_all = "camelCase")]
    SignoutRevoke {
        group: String,
        server: String,
        handoff: bool,
    },
}

/// A failure of an account action, keeping the server's named refusal. A
/// server this computer could not reach is `unreachable` here, and only
/// here: every other operation keeps its earlier codes.
fn named(e: spaces_client::Error) -> Failure {
    match e {
        spaces_client::Error::Account(code) => Failure(code),
        spaces_client::Error::Transport => Failure("unreachable"),
        other => other.into(),
    }
}

/// The same for a failure of `connect`, already a [`Failure`]: the
/// operation could not open a session with the server.
fn reach(f: Failure) -> Failure {
    if f.code() == "unavailable" {
        Failure("unreachable")
    } else {
        f
    }
}

/// Helper bytes: base64url without padding, as the Net helper hands them out.
fn b64(s: &str) -> Result<Vec<u8>> {
    BASE64URL_NOPAD.decode(s.as_bytes()).map_err(|_| INVALID)
}

fn chain(links: &[String]) -> Result<Vec<Vec<u8>>> {
    links.iter().map(|l| b64(l)).collect()
}

fn until(t: Option<u64>) -> Value {
    t.map_or(Value::Null, |t| json!(t))
}

/// The private server of `fingerprint` (hex) in this profile.
fn server(profile: &Profile, fingerprint: &str) -> Result<Arc<Endpoint>> {
    let f: [u8; 32] = fixed(fingerprint)?;
    profile
        .servers
        .iter()
        .find(|s| s.server.fingerprint() == f)
        .cloned()
        .ok_or(Failure("trust_failed"))
}

/// The Group of a local handle and its private server. Hosted Groups bind
/// devices through the pass and take no account devices.
fn private(profile: &Profile, handle: &str) -> Result<(Id, Arc<Endpoint>)> {
    let binding = profile
        .groups
        .iter()
        .find(|g| g.handle == handle)
        .ok_or(crate::DENIED)?;
    match &binding.home {
        Home::Private(server) => Ok((binding.group, server.clone())),
        Home::Plus(_) => Err(Failure("unsupported")),
    }
}

pub(super) async fn account(profile: &mut Profile, input: &str) -> Result<Value> {
    match object::<Request>(input)? {
        Request::Register {
            group_id,
            tag,
            tag_key_id,
            binding,
            list,
            chain: links,
        } => {
            let (group, endpoint) = private(profile, &group_id)?;
            let (tag, tag_key_id) = (fixed(&tag)?, fixed(&tag_key_id)?);
            let (binding, list, links) = (b64(&binding)?, b64(&list)?, chain(&links)?);
            let entry = profile
                .groups
                .iter()
                .find(|g| g.handle == group_id)
                .ok_or(crate::DENIED)?;
            let mut client = connect_anew(&profile.groups, &group_id)
                .await
                .map_err(reach)?;
            if !client.serves_account_devices() {
                return Err(Failure("unsupported"));
            }
            let (member, device) = (client.member(), client.device_id());
            let statement = RevokeStatement {
                group,
                member,
                device,
            }
            .signed_with(entry)
            .map_err(|_| STORAGE)?;
            client
                .account_register(&Register {
                    tag,
                    tag_key_id,
                    statement: statement.clone(),
                    binding,
                })
                .await
                .map_err(named)?;
            drop(client);
            // Kept for sign-out: it revokes this device even after its key
            // is gone.
            profile.db.execute(
                "INSERT INTO account_statements VALUES(?,?,?)
                 ON CONFLICT(grp,destination) DO UPDATE SET statement=excluded.statement",
                params![group, destination(&endpoint)?, statement],
            )?;
            // Registered, the device has no access until a list verifies it.
            let (_, fresh) = endpoint
                .account_open(
                    entry,
                    group,
                    Refresh {
                        list,
                        chain: links,
                        list_digest: None,
                    },
                )
                .await
                .map_err(named)?;
            Ok(json!({"groupId":group_id,"group":hex::encode(group),
                "member":hex::encode(member),"device":hex::encode(device),
                "freshUntil":until(fresh)}))
        }
        Request::Refresh {
            group_id,
            list,
            chain: links,
        } => {
            let (group, endpoint) = private(profile, &group_id)?;
            let refresh = Refresh {
                list: b64(&list)?,
                chain: chain(&links)?,
                list_digest: None,
            };
            let entry = profile
                .groups
                .iter()
                .find(|g| g.handle == group_id)
                .ok_or(crate::DENIED)?;
            // On an open session while the device has access; a suspended
            // device opens with the list instead.
            let fresh = match connect_anew(&profile.groups, &group_id).await {
                Ok(mut client) if refresh.list.len() <= spaces_core::wire::account::LIST_PART => {
                    if !client.serves_account_devices() {
                        return Err(Failure("unsupported"));
                    }
                    client.account_refresh(&refresh).await.map_err(named)?
                }
                _ => {
                    endpoint
                        .account_open(entry, group, refresh)
                        .await
                        .map_err(named)?
                        .1
                }
            };
            Ok(json!({"groupId":group_id,"group":hex::encode(group),"freshUntil":until(fresh)}))
        }
        Request::Issue {
            group_id,
            tag,
            ticket_id,
            secret,
        } => {
            let (group, _) = private(profile, &group_id)?;
            let secret: Zeroizing<[u8; 32]> = Zeroizing::new(fixed(&secret)?);
            let issue = Issue {
                tag: fixed(&tag)?,
                id: fixed(&ticket_id)?,
                hash: ticket_hash(&*secret),
            };
            let mut client = connect_anew(&profile.groups, &group_id)
                .await
                .map_err(reach)?;
            client.account_ticket(&issue).await.map_err(named)?;
            Ok(json!({"groupId":group_id,"group":hex::encode(group),"ticketId":ticket_id}))
        }
        Request::Challenge {
            operation_id,
            group,
            member,
            server: fingerprint,
            ticket_id,
        } => {
            let link = journal(
                profile,
                &operation_id,
                &group,
                &member,
                &fingerprint,
                &ticket_id,
            )?;
            let endpoint = profile.server_for(&link.destination)?;
            let c = endpoint
                .ticket_challenge(&link.key()?, link.group, link.member, link.ticket)
                .await
                .map_err(named)?;
            // The helper binds this new key (`account.groups.bind`), so the
            // answer names it, as the helper takes it.
            let device_key = BASE64URL_NOPAD.encode(link.key()?.public_key().as_bytes());
            Ok(json!({"operationId":operation_id,"group":group,
                "challenge":hex::encode(c.challenge),"expires":c.expires,
                "deviceKey":device_key}))
        }
        Request::Redeem {
            operation_id,
            group,
            member,
            server: fingerprint,
            ticket_id,
            secret,
            list,
            chain: links,
            binding,
            envelope,
        } => {
            let link = journal(
                profile,
                &operation_id,
                &group,
                &member,
                &fingerprint,
                &ticket_id,
            )?;
            let endpoint = profile.server_for(&link.destination)?;
            let key = link.key()?;
            let redeem = Redeem {
                member: link.member,
                ticket: link.ticket,
                secret: fixed(&secret)?,
                list: b64(&list)?,
                list_digest: None,
                chain: chain(&links)?,
                binding: b64(&binding)?,
                fresh: envelope.as_deref().map(b64).transpose()?,
            };
            let redeemed = endpoint
                .redeem_ticket(&key, link.group, redeem)
                .await
                .map_err(named)?;
            let (state, member_id, device, fresh, active) = match redeemed {
                Redeemed::Active(client, fresh) => {
                    ("active", client.member(), client.device_id(), fresh, true)
                }
                Redeemed::Suspended { member, device } => {
                    ("suspended", member, device, None, false)
                }
                Redeemed::Revoked { member, device } => ("revoked", member, device, None, false),
            };
            let mut reply = json!({"operationId":operation_id,"group":group,
                "member":hex::encode(member_id),"device":hex::encode(device),
                "state":state,"freshUntil":until(fresh)});
            if active {
                let handle = profile.bind(&endpoint, link.group, key)?;
                reply["groupId"] = json!(handle);
            }
            Ok(reply)
        }
        Request::Remove { group_id, tag } => {
            let (group, _) = private(profile, &group_id)?;
            let tag = fixed(&tag)?;
            let mut client = connect_anew(&profile.groups, &group_id)
                .await
                .map_err(reach)?;
            let revoked = client.account_remove(tag).await.map_err(named)?;
            Ok(json!({"groupId":group_id,"group":hex::encode(group),
                "revoked":revoked.map(hex::encode)}))
        }
        Request::SignoutCheck { group_id, plan } => {
            let (group, endpoint) = private(profile, &group_id)?;
            let statement = statement(profile, group, &endpoint)?;
            let plan = match plan {
                PlanInput::None => Plan::None,
                PlanInput::Delete => Plan::Delete,
                PlanInput::Transfer {
                    successor,
                    acceptance,
                } => Plan::Transfer {
                    successor: fixed(&successor)?,
                    acceptance: hex::decode(acceptance).map_err(|_| INVALID)?,
                },
            };
            let answer = revoke(&endpoint, group, statement, true, true, plan).await?;
            let (ready, stranded) = match answer {
                RevokeAnswer::Ready => (true, Vec::new()),
                RevokeAnswer::HandoffNeeded(tags) => (false, tags),
                RevokeAnswer::Revoked => return Err(Failure("revoked")),
            };
            Ok(
                json!({"groupId":group_id,"group":hex::encode(group),"ready":ready,
                "stranded":stranded.iter().map(hex::encode).collect::<Vec<_>>()}),
            )
        }
        Request::SignoutRevoke {
            group,
            server: fingerprint,
            handoff,
        } => {
            let group_id: Id = fixed(&group)?;
            let endpoint = server(profile, &fingerprint)?;
            let statement = statement(profile, group_id, &endpoint)?;
            let answer = revoke(&endpoint, group_id, statement, handoff, false, Plan::None).await?;
            let (state, stranded) = match answer {
                RevokeAnswer::Revoked => ("revoked", Vec::new()),
                RevokeAnswer::HandoffNeeded(tags) => ("handoff_needed", tags),
                RevokeAnswer::Ready => return Err(Failure("unavailable")),
            };
            Ok(json!({"group":group,"state":state,
                "stranded":stranded.iter().map(hex::encode).collect::<Vec<_>>()}))
        }
    }
}

/// The revoke statement this device registered for `group`.
fn statement(profile: &Profile, group: Id, endpoint: &Endpoint) -> Result<Vec<u8>> {
    profile
        .db
        .query_row(
            "SELECT statement FROM account_statements WHERE grp=? AND destination=?",
            params![group, destination(endpoint)?],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(crate::DENIED)
}

/// Send a revoke statement, carried by a throwaway key: it works after this
/// device's own key is deleted.
async fn revoke(
    endpoint: &Endpoint,
    group: Id,
    statement: Vec<u8>,
    handoff: bool,
    check: bool,
    plan: Plan,
) -> Result<RevokeAnswer> {
    let carrier = new_key()?;
    endpoint
        .revoke_statement(
            &carrier,
            group,
            Revocation {
                statement,
                handoff,
                check,
                plan,
            },
        )
        .await
        .map_err(named)
}

fn new_key() -> Result<SoftwareKey> {
    loop {
        let secret = Zeroizing::new(spaces_client::random::<32>().map_err(|_| STORAGE)?);
        if let Ok(key) = SoftwareKey::from_secret_bytes(&secret) {
            return Ok(key);
        }
    }
}

/// One redemption of one ticket by this computer.
struct Link {
    group: Id,
    member: Id,
    ticket: Id,
    secret: Zeroizing<[u8; 32]>,
    destination: String,
}

impl Link {
    fn key(&self) -> Result<SoftwareKey> {
        SoftwareKey::from_secret_bytes(&self.secret).map_err(|_| STORAGE)
    }
}

/// The new device key of `op`: made and journaled on the first call, and the
/// same on every later call for that operation, so a lost reply never makes
/// a second key. The same operation ID with another target is refused.
fn journal(
    profile: &Profile,
    op: &str,
    group: &str,
    member: &str,
    fingerprint: &str,
    ticket: &str,
) -> Result<Link> {
    if !token(op) {
        return Err(INVALID);
    }
    let (group, member, ticket): (Id, Id, Id) = (fixed(group)?, fixed(member)?, fixed(ticket)?);
    let endpoint = server(profile, fingerprint)?;
    let destination = destination(&endpoint)?;
    let read = |profile: &Profile| -> Result<Option<Link>> {
        Ok(profile
            .db
            .query_row(
                "SELECT grp,member,ticket,secret,destination FROM account_links WHERE op_id=?",
                [op],
                |r| {
                    Ok(Link {
                        group: r.get(0)?,
                        member: r.get(1)?,
                        ticket: r.get(2)?,
                        secret: Zeroizing::new(r.get(3)?),
                        destination: r.get(4)?,
                    })
                },
            )
            .optional()?)
    };
    if let Some(link) = read(profile)? {
        if (link.group, link.member, link.ticket) != (group, member, ticket)
            || link.destination != destination
        {
            return Err(Failure("id_conflict"));
        }
        return Ok(link);
    }
    let key = new_key()?;
    profile.db.execute(
        "INSERT INTO account_links VALUES(?,?,?,?,?,?)",
        params![op, group, member, ticket, &*key.secret_bytes(), destination],
    )?;
    read(profile)?.ok_or(STORAGE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every named refusal reaches `groups.account` as its own code, and any
    /// other operation as `access_denied`.
    #[test]
    fn named_refusals_reach_only_account_replies() {
        for code in spaces_core::wire::account::CODES {
            assert_eq!(named(spaces_client::Error::Account(code)).code(), *code);
            assert_eq!(
                Failure::from(spaces_client::Error::Account(code)).code(),
                "access_denied"
            );
        }
        assert_eq!(
            named(spaces_client::Error::Unsupported).code(),
            "unsupported"
        );
        assert_eq!(named(spaces_client::Error::Denied).code(), "access_denied");
    }

    #[test]
    fn helper_bytes_are_base64url_without_padding() {
        assert_eq!(b64("AQID").unwrap(), vec![1, 2, 3]);
        assert!(b64("AQID=").is_err());
        assert!(b64("AQ+/").is_err());
    }
}
