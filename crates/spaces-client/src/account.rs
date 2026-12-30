//! Account devices (`docs/groups-account-devices.md`): the frames and logins
//! of `spaces_core::wire::account`. Each one needs the server's
//! `account-devices` echo; without it the login is never sent
//! ([`Error::Unsupported`]).
use crate::{count, transport::Transport, Client, Endpoint, Error, Result};
use mousse_net_core::identity::SoftwareKey;
use spaces_core::{
    wire::{
        account::{
            list_digest, Issue, ListPart, Redeem, Refresh, Register, Remove, Revocation,
            TicketChallenge,
        },
        Fields, Login, SpaceSigner,
        Value::Bytes,
    },
    Id,
};

/// Where a redeemed ticket's device stands.
// Returned once per redemption; boxing the session would only add an
// allocation.
#[allow(clippy::large_enum_variant)]
pub enum Redeemed<'a> {
    /// A session opened: the device is active and fresh, until the server's
    /// `fresh until` (Unix ms) when it names one.
    Active(Client<'a>, Option<u64>),
    /// A retry of a ticket this key already redeemed: only the original
    /// identity, and no session.
    Suspended {
        member: Id,
        device: Id,
    },
    Revoked {
        member: Id,
        device: Id,
    },
}

/// The answer to a revoke statement.
#[derive(Debug, PartialEq, Eq)]
pub enum RevokeAnswer {
    Ready,
    Revoked,
    HandoffNeeded(Vec<[u8; 16]>),
}

/// The server's `fresh until` in an `open` answer (field 9), if any.
fn fresh_until(f: &mut Fields) -> Result<Option<u64>> {
    match f.optional(9) {
        None => Ok(None),
        Some(spaces_core::wire::Value::Uint(t)) => Ok(Some(t)),
        Some(_) => Err(Error::Invalid),
    }
}

/// Send a list too large for the login frame after the login, in parts.
fn by_digest(list: &mut Vec<u8>) -> Option<(Vec<u8>, [u8; 32])> {
    if list.len() <= spaces_core::wire::account::LIST_PART {
        return None;
    }
    let whole = std::mem::take(list);
    let digest = list_digest(&whole);
    Some((whole, digest))
}

/// After a login that named its list by digest, send the parts; the reply
/// to the last part is the login's own answer.
async fn send_parts(t: &mut Transport, first: Fields, list: Option<Vec<u8>>) -> Result<Fields> {
    let Some(list) = list else {
        return Ok(first);
    };
    let mut first = first;
    if first.text(1)? != "list" {
        return Err(Error::Invalid);
    }
    let mut answer = None;
    t.named = true;
    for part in ListPart::split(&list) {
        match t.exchange("list.part", part.encode(), "ok").await {
            Ok(f) => answer = Some(f),
            Err(e) => {
                t.named = false;
                return Err(e);
            }
        }
    }
    t.named = false;
    answer.ok_or(Error::Invalid)
}

impl Endpoint {
    /// `ticket.challenge`: a one-time challenge for `ticket` and this key.
    pub async fn ticket_challenge(
        &self,
        device: &SoftwareKey,
        group: Id,
        member: Id,
        ticket: Id,
    ) -> Result<TicketChallenge> {
        let login = Login::TicketChallenge { member, ticket };
        let (_, f) = Transport::authenticate(self, device, Some(group), login).await?;
        let mut f = f;
        let c = TicketChallenge {
            challenge: f.fixed(1)?,
            expires: count(&mut f, 2)?,
        };
        f.finish()?;
        Ok(c)
    }

    /// `device.ticket`: redeem a ticket with this new key. A list larger
    /// than one part follows the login in parts.
    pub async fn redeem_ticket<'a>(
        &self,
        device: &'a SoftwareKey,
        group: Id,
        mut redeem: Redeem,
    ) -> Result<Redeemed<'a>> {
        let parts = by_digest(&mut redeem.list).map(|(list, digest)| {
            redeem.list_digest = Some(digest);
            list
        });
        let login = Login::DeviceTicket(redeem);
        let (mut t, f) = Transport::authenticate(self, device, Some(group), login).await?;
        let mut f = send_parts(&mut t, f, parts).await?;
        let member: Id = f.fixed(1)?;
        if let Some(spaces_core::wire::Value::Text(state)) = f.optional(8) {
            let device_id: Id = f.fixed(3)?;
            return match state.as_str() {
                "suspended" => Ok(Redeemed::Suspended {
                    member,
                    device: device_id,
                }),
                "revoked" => Ok(Redeemed::Revoked {
                    member,
                    device: device_id,
                }),
                _ => Err(Error::Invalid),
            };
        }
        let until = fresh_until(&mut f)?;
        Ok(Redeemed::Active(
            Client::opened(self, t, device, group, member, f)?,
            until,
        ))
    }

    /// `account.open`: open with the newest list naming this device. A list
    /// larger than one part follows the login in parts.
    pub async fn account_open<'a, K: SpaceSigner + ?Sized>(
        &self,
        device: &'a K,
        group: Id,
        mut refresh: Refresh,
    ) -> Result<(Client<'a, K>, Option<u64>)> {
        let parts = by_digest(&mut refresh.list).map(|(list, digest)| {
            refresh.list_digest = Some(digest);
            list
        });
        let login = Login::AccountOpen(refresh);
        let (mut t, f) =
            Transport::authenticate_with(self, Some(group), login, |login, challenge, request| {
                Ok(login.body_with_signer(challenge, Some(group), request, device)?)
            })
            .await?;
        let mut f = send_parts(&mut t, f, parts).await?;
        let member = f.fixed(1)?;
        let until = fresh_until(&mut f)?;
        Ok((Client::opened(self, t, device, group, member, f)?, until))
    }

    /// `revoke.statement`, signed with `carrier`: any key, since the
    /// statement is the authority.
    pub async fn revoke_statement(
        &self,
        carrier: &SoftwareKey,
        group: Id,
        revocation: Revocation,
    ) -> Result<RevokeAnswer> {
        let login = Login::RevokeStatement(revocation);
        let (_, mut f) = Transport::authenticate(self, carrier, Some(group), login).await?;
        let answer = match f.text(1)?.as_str() {
            "ready" => RevokeAnswer::Ready,
            "revoked" => RevokeAnswer::Revoked,
            "handoff_needed" => RevokeAnswer::HandoffNeeded(
                f.array(2)?
                    .into_iter()
                    .map(|v| match v {
                        Bytes(b) => b.try_into().map_err(|_| Error::Invalid),
                        _ => Err(Error::Invalid),
                    })
                    .collect::<Result<_>>()?,
            ),
            _ => return Err(Error::Invalid),
        };
        Ok(answer)
    }
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Whether the server echoed `account-devices` on this session.
    pub fn serves_account_devices(&self) -> bool {
        self.transport.server_account
    }

    async fn account(&mut self, kind: &str, body: Vec<u8>) -> Result<Fields> {
        if !self.transport.server_account {
            return Err(Error::Unsupported);
        }
        let t = self.ready().await?;
        t.named = true;
        let answer = t.exchange(kind, body, "ok").await;
        t.named = false;
        answer
    }

    /// `account.register`. The device has no access afterwards until it
    /// opens with a list ([`Endpoint::account_open`]).
    pub async fn account_register(&mut self, r: &Register) -> Result<()> {
        self.account("account.register", r.encode())
            .await?
            .finish()?;
        Ok(())
    }

    /// `account.refresh`, with the list inline: the server's new `fresh
    /// until` (Unix ms), when it names one.
    pub async fn account_refresh(&mut self, r: &Refresh) -> Result<Option<u64>> {
        let mut f = self.account("account.refresh", r.encode()).await?;
        let until = match f.optional(1) {
            None => None,
            Some(spaces_core::wire::Value::Uint(t)) => Some(t),
            Some(_) => return Err(Error::Invalid),
        };
        f.finish()?;
        Ok(until)
    }

    /// `account.ticket`.
    pub async fn account_ticket(&mut self, issue: &Issue) -> Result<()> {
        self.account("account.ticket", issue.encode())
            .await?
            .finish()?;
        Ok(())
    }

    /// `account.remove`: the device this call revoked, if any.
    pub async fn account_remove(&mut self, tag: [u8; 16]) -> Result<Option<Id>> {
        let mut f = self
            .account("account.remove", Remove { tag }.encode())
            .await?;
        let revoked = match f.optional(1) {
            None => None,
            Some(Bytes(b)) => Some(b.try_into().map_err(|_| Error::Invalid)?),
            Some(_) => return Err(Error::Invalid),
        };
        f.finish()?;
        Ok(revoked)
    }
}
