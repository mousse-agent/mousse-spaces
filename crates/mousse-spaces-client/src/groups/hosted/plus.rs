//! Embedded clients supply authenticated HTTP transport only. The profile owns
//! the operation, device key and pass, including recovery after a process exit.
use super::*;
use crate::{Operation, DENIED};
use mousse_net_core::cbor::{
    self, Fields,
    Value::{self as Wire, Bytes, Map, Text},
};
use std::future::Future;

const CONFLICT: Failure = Failure("conflict");
/// These two are about the phone and its account, not about one Group.
const OFFLINE: Failure = Failure("offline");
const SIGNED_OUT: Failure = Failure("signed_out");
impl From<cbor::FieldError> for Failure {
    fn from(_: cbor::FieldError) -> Self {
        UNAVAILABLE
    }
}

struct Plus<F>(F);
impl<F, T> Plus<F>
where
    F: Fn(&'static str, Vec<u8>) -> T,
    T: Future<Output = Option<(u16, Vec<u8>)>>,
{
    async fn post(&self, path: &'static str, fields: Vec<(u64, Wire)>) -> Result<Fields> {
        let (status, body) = (self.0)(path, cbor::encode(&Map(fields)))
            .await
            .ok_or(OFFLINE)?;
        if status == 401 {
            return Err(SIGNED_OUT);
        }
        let mut f = Fields::decode(&body)?;
        if status == 200 {
            return Ok(f);
        }
        Err(match (status, f.text(1)?.as_str()) {
            (404, "not_found") => UNKNOWN,
            (409, "conflict") => CONFLICT,
            (409, "quota") => Failure("group_limit"),
            (402, "not_plus") => Failure("not_plus"),
            (503, "no_capacity") => Failure("no_capacity"),
            (503, "issuer_not_ready") => Failure("issuer_not_ready"),
            (429, _) => Failure("rate_limited"),
            (500, _) => Failure("internal"),
            _ => UNAVAILABLE,
        })
    }
    async fn pins(&self, p: &mut Profile) -> Result<()> {
        let mut reply = self.post("/v1/spaces/issuers", vec![]).await?;
        let generation = reply.uint(1)?;
        let mut keys = vec![];
        for entry in reply.array(2)? {
            let mut fields = Fields::from_value(entry)?;
            keys.push(hex::encode(fields.fixed::<65>(2)?));
        }
        issuers(
            p,
            &json!({"issuers":keys,"generation":generation}).to_string(),
        )?;
        Ok(())
    }
    async fn resolve(
        &self,
        p: &mut Profile,
        space: Id,
        key: Vec<u8>,
        initialize: Option<Id>,
    ) -> Result<()> {
        let purpose = if initialize.is_some() {
            "initialize"
        } else {
            "open"
        };
        let mut fields = vec![
            (1, Bytes(spaces_client::random::<16>()?.to_vec())),
            (2, Bytes(space.to_vec())),
            (3, Bytes(key)),
            (4, Text(purpose.into())),
        ];
        if let Some(id) = initialize {
            fields.push((5, Bytes(id.to_vec())))
        }
        let mut r = self.post("/v1/spaces/resolve", fields).await?;
        let url = r.text(1)?;
        let host = url.strip_prefix("wss://").ok_or(INVALID)?;
        let host = host.strip_suffix('/').unwrap_or(host);
        let input=json!({"spaceId":hex::encode(space),"purpose":purpose,"creationOpId":initialize.map(hex::encode),
            "origin":format!("https://{host}"),"serverKey":hex::encode(r.fixed::<65>(2)?),
            "pass":hex::encode(r.bytes(4)?),"expires":r.uint(5)?}).to_string();
        match supply(p, &input) {
            Err(INVALID_PASS) => {
                self.pins(p).await?;
                supply(p, &input)?;
            }
            result => {
                result?;
            }
        }
        Ok(())
    }
    async fn creation(&self, p: &mut Profile, input: &str, cancel: bool) -> Result<Value> {
        let req: Create = object(input)?;
        let op: Id = fixed(&req.op_id)?;
        if let Some(pending) = p.pending_hosted()? {
            if pending["opId"] != req.op_id {
                return Err(Failure("busy"));
            }
        } else if cancel && row(p, op)?.is_none() {
            return Ok(json!({"state":"failed","errorCode":"cancelled"}));
        }
        if cancel {
            p.db.execute(
                "UPDATE hosted SET state='cancelling' WHERE op_id=? AND state!='created'",
                [op],
            )?;
            p.initializing.remove(&op);
        }
        let cancel = matches!(row(p, op)?.map(|r| r.phase), Some(Phase::Cancelling));
        if !cancel && !p.has_plus_issuers() {
            self.pins(p).await?;
        }
        let local = if cancel {
            status(p, &json!({"opId":req.op_id}).to_string())?
        } else {
            create(p, input).await?
        };
        p.take_events();
        if local["state"] == "created" {
            return Ok(local);
        }
        let key =
            hex::decode(local["devicePublicKey"].as_str().ok_or(STORAGE)?).map_err(|_| STORAGE)?;
        let id = Bytes(op.to_vec());
        let action = if cancel {
            Text("cancel".into())
        } else {
            Bytes(key.clone())
        };
        let reply = self
            .post("/v1/spaces/reserve", vec![(1, id), (2, action)])
            .await;
        let reason = match reply {
            Ok(mut r) => {
                let state = r.text(2)?;
                match state.as_str() {
                    "active" | "reserved" => {
                        let space: Id = r.fixed(1)?;
                        if cancel {
                            if state != "active" {
                                return Err(UNAVAILABLE);
                            }
                            p.db.execute(
                                "UPDATE hosted SET state='initializing',space=? WHERE op_id=?",
                                params![space, op],
                            )?;
                        }
                        // Staging and the node's assignment refresh are asynchronous.
                        let init = (state == "reserved").then_some(op);
                        for delay in [0, 250, 750, 1500, 2000] {
                            if delay > 0 {
                                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                            }
                            let result = match self.resolve(p, space, key.clone(), init).await {
                                Ok(()) => create(p, input).await,
                                Err(e) => Err(e),
                            };
                            if init.is_none() || !matches!(result, Err(CONFLICT | PASS_REQUIRED)) {
                                return result;
                            }
                            p.take_events();
                        }
                        return Err(UNAVAILABLE);
                    }
                    "cancelling" => return Ok(json!({"state":"cancelling"})),
                    "deleted" | "expired" | "cancelled" => state,
                    _ => return Err(UNAVAILABLE),
                }
            }
            Err(UNKNOWN) if cancel => "cancelled".into(),
            Err(e) if matches!(e.code(), "group_limit" | "not_plus") => e.code().into(),
            Err(e) => return Err(e),
        };
        let deleted_aliases: Vec<String> = p
            .db
            .prepare("SELECT key_alias FROM hosted WHERE op_id=? AND state!='created' AND key_alias IS NOT NULL")?
            .query_map([op], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        p.db.execute(
            "DELETE FROM hosted WHERE op_id=? AND state!='created'",
            [op],
        )?;
        if let Some(store) = &p.hosted_key_store {
            for alias in deleted_aliases {
                store.delete(&alias);
            }
        }
        p.initializing.remove(&op);
        Ok(json!({"state":"failed","errorCode":reason}))
    }
}
impl Profile {
    /// Recover the original immutable submission without exposing its key.
    pub fn pending_hosted(&self) -> Result<Option<Value>> {
        let row: Option<(Id, String)> = self
            .db
            .query_row(
                "SELECT op_id,request FROM hosted WHERE state!='created' ORDER BY rowid LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(id, request)| {
            let mut value: Value = serde_json::from_str(&request).map_err(|_| STORAGE)?;
            value["opId"] = json!(hex::encode(id));
            value["target"] = json!("hosted");
            Ok(value)
        })
        .transpose()
    }

    /// Ask Plus once for a fresh `open` pass of this hosted Group, and use it
    /// from now on: call it on a watch's `pass.needed`, which renews the open
    /// socket, and when a watch is refused with `pass_required`. It makes one
    /// `resolve`, and looks up the issuer keys once when they have changed.
    /// On an error the pass that is there stays, unless its issuer is no longer
    /// trusted. `pass_expired` means that this device's clock is wrong: a pass
    /// lasts far longer than the request for it. `not_found` means Plus has
    /// no such Group for this device.
    pub async fn plus_renew<F, T>(&mut self, group: &str, post: F) -> Result<()>
    where
        F: Fn(&'static str, Vec<u8>) -> T,
        T: Future<Output = Option<(u16, Vec<u8>)>>,
    {
        let binding = self
            .groups
            .iter()
            .find(|b| b.hosted().is_some() && b.handle == group)
            .ok_or(DENIED)?;
        let (space, key) = (binding.group, binding.public.as_bytes().to_vec());
        match Plus(post).resolve(self, space, key, None).await {
            Err(UNKNOWN) => Err(Failure("not_found")),
            other => other,
        }
    }

    /// The callback is bound to one linked account for the whole request.
    pub async fn plus_request<F, T>(&mut self, method: &str, input: &str, post: F) -> Result<Value>
    where
        F: Fn(&'static str, Vec<u8>) -> T,
        T: Future<Output = Option<(u16, Vec<u8>)>>,
    {
        let plus = Plus(post);
        match method {
            "groups.usage" => {
                let mut r = plus
                    .post("/v1/spaces/list", vec![(2, Text("usage".into()))])
                    .await?;
                return Ok(json!({"used":r.uint(1)?,"limit":r.uint(2)?}));
            }
            "groups.create" | "groups.cancel" => {
                return plus.creation(self, input, method == "groups.cancel").await
            }
            _ => {}
        }
        let op: Operation = serde_json::from_value(json!(method)).map_err(|_| INVALID)?;
        // The runner's view of a personal bot's sealed record is the
        // desktop's alone: never through the phone.
        if matches!(op, Operation::RightsRead) && crate::runner_asked(input) {
            return Err(crate::DENIED);
        }
        // Approvals are the profile's, not one Group's: no groupId, so never
        // ask for a Group pass and never pick a Group. The profile's own
        // handling spans every Group the owner's bots are in.
        if matches!(
            op,
            Operation::ApprovalsList
                | Operation::ApprovalsDecide
                | Operation::ApprovalsRevise
                | Operation::ApprovalsEnd
                | Operation::ApprovalsDraftContext
                | Operation::ApprovalsDraftSupply
                | Operation::ApprovalsDraftFail
        ) {
            return match self.request(op, input).await {
                Err(PASS_REQUIRED) => Err(UNAVAILABLE),
                other => other,
            };
        }
        if !matches!(
            op,
            Operation::List
                | Operation::Info
                | Operation::ChannelInfo
                | Operation::Audience
                | Operation::Features
                | Operation::RolesList
                | Operation::RolesSave
                | Operation::RolesRemove
                | Operation::RightsRead
                | Operation::RightsSave
                | Operation::RightsAgree
                | Operation::ReceiptsList
                | Operation::PrivateChannels
                | Operation::PrivateList
                | Operation::PrivateStart
                | Operation::PrivateOpen
                | Operation::PrivateHistory
                | Operation::PrivateSend
                | Operation::PrivatePeople
                | Operation::PrivatePreview
                | Operation::PrivateStatus
                | Operation::PrivateDraftsList
                | Operation::PrivateDraftsSave
                | Operation::RequestsList
                | Operation::RequestsCancel
                | Operation::RequestsConfirm
                | Operation::RequestsMine
                | Operation::Open
                | Operation::History
                | Operation::MessagesGet
                | Operation::MessagesRead
                | Operation::MessagesEdit
                | Operation::MessagesRemove
                | Operation::MessagesAnswer
                | Operation::React
                | Operation::Send
                | Operation::FilesBegin
                | Operation::FilesPart
                | Operation::FilesRead
                | Operation::PictureRead
                | Operation::PictureSet
                | Operation::PendingList
                | Operation::PendingDecide
                | Operation::Devices
                | Operation::Leave
                | Operation::Delete
                | Operation::CommandStatus
        ) {
            return Err(INVALID);
        }
        // Needs left by earlier requests are not this one's.
        self.take_events();
        let result = self.request(op, input).await;
        if !matches!(result, Err(PASS_REQUIRED)) {
            return result;
        }
        let event = self
            .take_events()
            .into_iter()
            .find(|e| e["purpose"] == "open")
            .ok_or(PASS_REQUIRED)?;
        let binding = self
            .groups
            .iter()
            .find(|b| b.hosted().is_some() && event["groupId"] == b.handle)
            .ok_or(INVALID)?;
        let (space, key) = (binding.group, binding.public.as_bytes().to_vec());
        let failed = match plus.resolve(self, space, key, None).await {
            Ok(()) => match self.request(op, input).await {
                // A fresh pass refused immediately by the node is a terminal denial
                // (revoked, reinstall refused, or ambiguous duplicate), not a transient pass miss.
                Err(PASS_REQUIRED) => DENIED,
                other => return other,
            },
            Err(error) => error,
        };
        if op != Operation::List || matches!(failed, OFFLINE | SIGNED_OUT) {
            return Err(failed);
        }
        // The list goes on without this Group.
        let code = match failed {
            UNKNOWN => "not_found",
            other => other.code(),
        };
        let mut input: Value = object(input)?;
        input["unreachable"] = json!({"groupId":event["groupId"],"code":code});
        self.request(op, &input.to_string()).await
    }
}
