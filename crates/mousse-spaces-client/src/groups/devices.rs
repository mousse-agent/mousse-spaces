//! `groups.devices`: list, approve and revoke this member's devices, show a
//! link for adding one, and add this profile as a new device of an existing
//! member, from that link or from the Group and member IDs.
use super::{
    commands::{execute, private_destination, token},
    connect, counter, join, object, Profile,
};
use crate::{
    profile::{destination, fixed, Home},
    Endpoint, Failure, Result, INVALID, STORAGE,
};
use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use spaces_client::locator;
use spaces_core::{
    wire::{Action, DeviceRequest},
    Id,
};
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "action")]
enum Request {
    #[serde(rename = "list", rename_all = "camelCase")]
    List {
        group_id: String,
        #[serde(default)]
        cursor: Option<String>,
        #[serde(default)]
        revoked: bool,
        /// Also name the server, for a new device that has several.
        #[serde(default)]
        include_server: bool,
        /// The `requestsNext` of the page before: the waiting requests
        /// after it. Asking with it, or with `pageRequests`, adds
        /// `requestsNext` to the reply while more requests wait.
        #[serde(default)]
        requests_cursor: Option<String>,
        #[serde(default)]
        page_requests: bool,
    },
    #[serde(rename = "approve", rename_all = "camelCase")]
    Approve {
        group_id: String,
        op_id: String,
        expected_revision: String,
        request_id: String,
    },
    #[serde(rename = "revoke", rename_all = "camelCase")]
    Revoke {
        group_id: String,
        op_id: String,
        expected_revision: String,
        device_id: String,
    },
    /// On a device of the member: a link their new device adds itself with.
    #[serde(rename = "link", rename_all = "camelCase")]
    Link { group_id: String },
    /// On the new device: apply, then repeat the same call to finish. Either
    /// a `locator` from `link`, or the Group and member IDs.
    #[serde(rename = "add", rename_all = "camelCase")]
    Add {
        operation_id: String,
        #[serde(default)]
        locator: Option<String>,
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        member_id: Option<String>,
        /// The server's key fingerprint, needed only with several servers.
        #[serde(default)]
        server: Option<String>,
    },
}

/// How long an add-device link is good for: the most the locator allows.
const LINK_MS: u64 = 300_000;

pub(super) async fn devices(profile: &mut Profile, input: &str) -> Result<Value> {
    match object::<Request>(input)? {
        Request::List {
            group_id,
            cursor,
            revoked,
            include_server,
            requests_cursor,
            page_requests,
        } => {
            let after = cursor.as_deref().map(fixed).transpose()?;
            let requests = requests_cursor.as_deref().map(fixed).transpose()?;
            let paged = page_requests || requests.is_some();
            let mut out = list(profile, &group_id, after, revoked, requests, paged).await?;
            // A parent that checks fields exactly gets a new one only when it
            // asked, or when it gave this profile several servers.
            if include_server || profile.servers.len() > 1 {
                let binding = profile.groups.iter().find(|g| g.handle == group_id);
                if let Some(Home::Private(server)) = binding.map(|b| &b.home) {
                    out["server"] = json!(hex::encode(server.server.fingerprint()));
                }
            }
            Ok(out)
        }
        Request::Approve {
            group_id,
            op_id,
            expected_revision,
            request_id,
        } => {
            // Hosted Groups bind devices via Mousse ID; never approve pairing requests.
            if profile
                .groups
                .iter()
                .any(|g| g.handle == group_id && g.hosted().is_some())
            {
                return Err(Failure("unsupported"));
            }
            let request: Id = fixed(&request_id)?;
            let text = json!({"kind":"device.approve","expectedRevision":expected_revision,
                "requestId":request_id})
            .to_string();
            // A journaled approval returns its receipt even after the request
            // was consumed. execute rejects a changed request under the same opId.
            let journaled: bool = profile.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM commands WHERE scope=? AND op_id=?)",
                params![group_id, op_id],
                |r| r.get(0),
            )?;
            if journaled {
                return replayed(profile, &group_id, &op_id, &text, &expected_revision).await;
            }
            // Approve only a request this device just listed, with its exact
            // key, however many wait before it.
            let applicant = {
                let mut client = connect(&profile.groups, &group_id).await?;
                find_request(&mut client, request).await?.applicant
            };
            command(
                profile,
                &group_id,
                &op_id,
                &text,
                &expected_revision,
                Action::ApproveDevice { request, applicant },
            )
            .await
        }
        Request::Revoke {
            group_id,
            op_id,
            expected_revision,
            device_id,
        } => {
            let device: Id = fixed(&device_id)?;
            let member = connect(&profile.groups, &group_id).await?.member();
            let text = json!({"kind":"device.revoke","expectedRevision":expected_revision,
                "deviceId":device_id})
            .to_string();
            command(
                profile,
                &group_id,
                &op_id,
                &text,
                &expected_revision,
                Action::Revoke { member, device },
            )
            .await
        }
        Request::Link { group_id } => link(profile, &group_id).await,
        Request::Add {
            operation_id,
            locator,
            group,
            member_id,
            server,
        } => {
            match (locator, group, member_id, server) {
                // Without the link's server trusted here: trust_failed.
                (Some(link), None, None, None) => add_linked(profile, &operation_id, &link).await,
                (None, Some(_), Some(_), _) if profile.servers.is_empty() => {
                    Err(Failure("unsupported"))
                }
                (None, Some(group), Some(member), server) => {
                    add_by_ids(profile, &operation_id, &group, &member, server.as_deref()).await
                }
                _ => Err(INVALID),
            }
        }
    }
}

async fn replayed(
    profile: &mut Profile,
    scope: &str,
    op: &str,
    text: &str,
    expected: &str,
) -> Result<Value> {
    let receipt = execute(
        &mut profile.db,
        &profile.groups,
        scope,
        op,
        text,
        counter(expected)?,
        None,
    )
    .await?;
    Ok(output(&receipt))
}

fn output(receipt: &super::commands::Receipt) -> Value {
    let mut out = json!({"revision": receipt.revision.to_string()});
    if let Some(id) = receipt.id {
        out["deviceId"] = json!(hex::encode(id));
    }
    out
}

async fn command(
    profile: &mut Profile,
    scope: &str,
    op: &str,
    text: &str,
    expected: &str,
    action: Action,
) -> Result<Value> {
    if !token(op) {
        return Err(INVALID);
    }
    let receipt = execute(
        &mut profile.db,
        &profile.groups,
        scope,
        op,
        text,
        counter(expected)?,
        Some(action),
    )
    .await?;
    Ok(output(&receipt))
}

/// One page of this member's waiting device requests after `after`, and
/// the cursor of the next (a live client, or a test's fake).
pub(super) trait RequestPages {
    async fn requests(&mut self, after: Option<Id>) -> Result<(Vec<DeviceRequest>, Option<Id>)>;
}

impl RequestPages for spaces_client::Client<'_, crate::profile::Binding> {
    async fn requests(&mut self, after: Option<Id>) -> Result<(Vec<DeviceRequest>, Option<Id>)> {
        let list = self.devices_with(None, false, after).await?;
        Ok((list.requests, list.requests_next))
    }
}

/// The waiting request `id`, following the server's request pages to the
/// end. They come in ID order, so each cursor must move on; one that does
/// not is `cannot_check`, never a loop. Not waiting: `access_denied`.
async fn find_request<P: RequestPages>(p: &mut P, id: Id) -> Result<DeviceRequest> {
    let mut after: Option<Id> = None;
    loop {
        let (rows, next) = p.requests(after).await?;
        if let Some(found) = rows.into_iter().find(|r| r.id == id) {
            return Ok(found);
        }
        match next {
            Some(n) if after.is_none_or(|a| n > a) => after = Some(n),
            Some(_) => return Err(Failure("cannot_check")),
            None => return Err(crate::DENIED),
        }
    }
}

async fn list(
    profile: &mut Profile,
    scope: &str,
    after: Option<Id>,
    revoked: bool,
    requests_after: Option<Id>,
    paged: bool,
) -> Result<Value> {
    let binding = profile
        .groups
        .iter()
        .find(|g| g.handle == scope)
        .ok_or(crate::DENIED)?;
    let group = binding.group;
    let mut client = connect(&profile.groups, scope).await?;
    let member = client.member();
    let list = client.devices_with(after, revoked, requests_after).await?;
    let devices: Vec<Value> = list
        .devices
        .iter()
        .map(|d| {
            let mut row =
                json!({"deviceId":hex::encode(d.id),"current":d.current,"revoked":d.revoked});
            if let Some(added_at) = d.added_at {
                row["addedAt"] = json!(added_at);
            }
            row
        })
        .collect();
    let requests: Vec<Value> = list
        .requests
        .iter()
        .map(|r| {
            json!({"requestId":hex::encode(r.id),
                "comparison":hex::encode(r.comparison(group, member)),"expires":r.expires})
        })
        .collect();
    let mut out = json!({"groupId":scope,"group":hex::encode(group),
        "memberId":hex::encode(member),"devices":devices,"requests":requests});
    if let Some(next) = list.next {
        out["next"] = json!(hex::encode(next));
    }
    // Only for a caller that pages requests: a parent that checks fields
    // exactly sees nothing new unless it asked.
    if let (true, Some(next)) = (paged, list.requests_next) {
        out["requestsNext"] = json!(hex::encode(next));
    }
    Ok(out)
}

struct Row {
    request: String,
    group: Id,
    member: Id,
    secret: Zeroizing<[u8; 32]>,
    pending: Option<DeviceRequest>,
    state: String,
    destination: String,
}

fn row(profile: &Profile, op: &str) -> Result<Option<Row>> {
    Ok(profile
        .db
        .query_row(
            "SELECT request,grp,member,secret,request_id,expires,state,destination
             FROM device_adds WHERE op_id=?",
            [op],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Id>(1)?,
                    r.get::<_, Id>(2)?,
                    r.get::<_, [u8; 32]>(3)?,
                    r.get::<_, Option<Id>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()?
        .map(
            |(request, group, member, secret, id, expires, state, destination)| {
                let secret = Zeroizing::new(secret);
                let pending =
                    match (id, expires) {
                        (Some(id), Some(expires)) => SoftwareKey::from_secret_bytes(&secret)
                            .ok()
                            .map(|k| DeviceRequest {
                                id,
                                applicant: k.public_key(),
                                expires: expires as u64,
                            }),
                        _ => None,
                    };
                Row {
                    request,
                    group,
                    member,
                    secret,
                    pending,
                    state,
                    destination,
                }
            },
        ))
}

fn pending(op: &str, row: &Row) -> Result<Value> {
    let p = row.pending.as_ref().ok_or(STORAGE)?;
    Ok(
        json!({"operationId":op,"state":"pending","requestId":hex::encode(p.id),
        "comparison":hex::encode(p.comparison(row.group, row.member)),"expires":p.expires}),
    )
}

/// The server a new device applies to. A Group ID goes only to the one named.
fn applying(profile: &Profile, fingerprint: Option<&str>) -> Result<Arc<Endpoint>> {
    let found = match (fingerprint, profile.servers.as_slice()) {
        (None, [only]) => Some(only),
        (None, _) => return Err(INVALID),
        (Some(f), servers) => {
            let f: [u8; 32] = fixed(f)?;
            servers.iter().find(|s| s.server.fingerprint() == f)
        }
    };
    found.cloned().ok_or(Failure("trust_failed"))
}

/// `link`: an add-device link for this member of a private server's Group,
/// for their new device. It names the server, the Group and the member, and
/// grants nothing: the member approves the request with its comparison code.
async fn link(profile: &mut Profile, scope: &str) -> Result<Value> {
    let binding = profile
        .groups
        .iter()
        .find(|g| g.handle == scope)
        .ok_or(crate::DENIED)?;
    // Hosted Groups bind devices via Mousse ID.
    let Home::Private(server) = &binding.home else {
        return Err(Failure("unsupported"));
    };
    let locator::Destination::Standalone(connection) = private_destination(server)? else {
        return Err(STORAGE);
    };
    let group = binding.group;
    let mut client = connect(&profile.groups, scope).await?;
    // No link from a device that lost its access.
    client.revision().await?;
    let member = client.member();
    drop(client);
    let now = spaces_client::now()?;
    let expires = now.saturating_add(LINK_MS);
    let link = locator::Locator::AddDevice {
        connection,
        group,
        member,
        expires,
    };
    let encoded = link
        .encode(locator::Format::AppUri, now, locator::Context::Remote)
        .map_err(|_| Failure("unsupported"))?;
    Ok(json!({"groupId":scope,"locator":encoded.as_str(),"expires":expires}))
}

/// From an add-device link. It is read on the first call only: repeating the
/// call finishes the same request, also after the link expired.
async fn add_linked(profile: &mut Profile, op: &str, input: &str) -> Result<Value> {
    let request = json!({ "locator": input }).to_string();
    add(profile, op, request, |profile| {
        let locator::Locator::AddDevice {
            connection,
            group,
            member,
            ..
        } = join::parse(input)?
        else {
            return Err(Failure("unsupported"));
        };
        Ok((
            group,
            member,
            profile.server_for(&join::reviewed(&connection))?,
        ))
    })
    .await
}

async fn add_by_ids(
    profile: &mut Profile,
    op: &str,
    group: &str,
    member: &str,
    server: Option<&str>,
) -> Result<Value> {
    let mut request = json!({"group":group,"memberId":member});
    if let Some(server) = server {
        request["server"] = json!(server);
    }
    add(profile, op, request.to_string(), |profile| {
        let (group, member): (Id, Id) = (fixed(group)?, fixed(member)?);
        // Most likely the hosted Group is meant, which adds no devices this
        // way. No private server hears of it, unless one is named.
        if server.is_none() && profile.groups.iter().any(|g| g.hosts(group)) {
            return Err(Failure("unsupported"));
        }
        Ok((group, member, applying(profile, server)?))
    })
    .await
}

/// Apply as a new device of `member`, journaled under `op` with `request`,
/// then finish on a later call. `target` names the Group, the member and the
/// server, and is asked only before the first application.
async fn add(
    profile: &mut Profile,
    op: &str,
    request: String,
    target: impl FnOnce(&Profile) -> Result<(Id, Id, Arc<Endpoint>)>,
) -> Result<Value> {
    if !token(op) {
        return Err(INVALID);
    }
    let saved = row(profile, op)?;
    let row = match saved {
        Some(row) if row.request != request => return Err(Failure("id_conflict")),
        Some(row) => row,
        None => {
            let (group, member, server) = target(&*profile)?;
            if profile.on_server(&server, group).is_some() {
                return Err(Failure("existing"));
            }
            let key = loop {
                let secret = Zeroizing::new(spaces_client::random::<32>()?);
                if let Ok(key) = SoftwareKey::from_secret_bytes(&secret) {
                    break key;
                }
            };
            profile.db.execute(
                "INSERT INTO device_adds(op_id,request,grp,member,secret,state,destination)
                 VALUES(?,?,?,?,?,'new',?)",
                params![
                    op,
                    request,
                    group,
                    member,
                    &*key.secret_bytes(),
                    destination(&server)?
                ],
            )?;
            row(profile, op)?.ok_or(STORAGE)?
        }
    };
    let key = SoftwareKey::from_secret_bytes(&row.secret).map_err(|_| STORAGE)?;
    let server = profile.server_for(&row.destination)?;
    // Approved already, even if an earlier reply was lost.
    match server.open(&key, row.group).await {
        Ok(_) => return added(profile, &server, op, &row, key),
        Err(spaces_client::Error::Denied) => {}
        Err(other) => return Err(other.into()),
    }
    if row.state == "added" {
        return Err(crate::DENIED);
    }
    if let Some(p) = &row.pending {
        if p.expires > spaces_client::now()? {
            return pending(op, &row);
        }
    }
    let request = server.add_device(&key, row.group, row.member).await?;
    profile.db.execute(
        "UPDATE device_adds SET request_id=?,expires=?,state='pending' WHERE op_id=?",
        params![request.id, request.expires as i64, op],
    )?;
    let row = Row {
        pending: Some(request),
        ..row
    };
    pending(op, &row)
}

fn added(
    profile: &mut Profile,
    server: &Arc<Endpoint>,
    op: &str,
    row: &Row,
    key: SoftwareKey,
) -> Result<Value> {
    let handle = profile.bind(server, row.group, key)?;
    profile
        .db
        .execute("UPDATE device_adds SET state='added' WHERE op_id=?", [op])?;
    Ok(json!({"operationId":op,"state":"added","groupId":handle}))
}

#[cfg(test)]
mod request_page_tests {
    use super::*;

    /// A server that hands back the same cursor it was given.
    struct Stuck;

    impl RequestPages for Stuck {
        async fn requests(&mut self, _: Option<Id>) -> Result<(Vec<DeviceRequest>, Option<Id>)> {
            Ok((Vec::new(), Some([1; 16])))
        }
    }

    #[test]
    fn a_request_cursor_that_does_not_move_on_is_cannot_check() {
        let found = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(find_request(&mut Stuck, [9; 16]));
        assert_eq!(found, Err(Failure("cannot_check")));
    }
}
