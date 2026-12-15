use spaces_core::{
    wire::{
        self, bytes, count,
        directory::{ChannelInfo, List},
        ensure, key, optional_id, pack, text, Action, Challenge, Fields, Frame, Login,
        PendingState, Proof,
        Value::*,
    },
    Id, PublicKey,
};
use spaces_store::{Service, SoftwareKey};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub(crate) struct Engine {
    pub store: Service,
    pub signing: SoftwareKey,
    pub creator: PublicKey,
}
pub(crate) enum State {
    New,
    Challenged(Challenge),
    Active {
        proof: Proof,
        channel_cursor: Option<(Id, u64)>,
    },
    Closed,
}

fn single(body: &[u8]) -> Result<Vec<u8>> {
    let mut f = Fields::decode(body)?;
    let value = f.bytes(1)?;
    f.finish()?;
    Ok(value)
}

// Never serialize the underlying SQLite, filesystem or parser error.
fn failure(error: Option<&spaces_store::Error>, established: bool) -> (&'static str, u64) {
    use spaces_core::Error as Policy;
    use spaces_store::Error;
    match error {
        Some(Error::Policy(policy)) => (
            match policy {
                Policy::NameUnavailable => "name_unavailable",
                Policy::InvalidName => "invalid_name",
                Policy::Conflict => "id_conflict",
                Policy::Stale => "stale_revision",
                Policy::Limit => "limit",
                Policy::Denied => "access_denied",
            },
            0,
        ),
        // Preserve policy outcomes such as a valid invite reaching capacity.
        // Storage conditions are private until the session is established.
        _ if !established => ("access_denied", 0),
        Some(Error::Busy) => ("busy", 1),
        Some(Error::Storage(_) | Error::Io(_) | Error::Invalid | Error::Random) => {
            ("storage_unavailable", 1)
        }
        None => ("access_denied", 0),
    }
}

impl Engine {
    pub fn respond(&mut self, state: &mut State, request: Frame) -> Frame {
        // Authentication consumes the challenge before consulting the Group.
        let established =
            matches!(&*state, State::Active { proof, .. } if proof.group() == request.group);
        let (kind, body) = match self.dispatch(state, &request) {
            Ok(response) => response,
            Err(err) => {
                let (code, retry) = failure(err.downcast_ref::<spaces_store::Error>(), established);
                // A stale continuation can restart at page one on this socket.
                if !(established && request.kind == "channel.list" && code == "stale_revision") {
                    *state = State::Closed;
                }
                ("error", pack(vec![(1, text(code)), (2, Uint(retry))]))
            }
        };
        Frame {
            id: request.id,
            group: request.group,
            kind: kind.into(),
            body,
        }
    }

    fn dispatch(&mut self, state: &mut State, r: &Frame) -> Result<(&'static str, Vec<u8>)> {
        let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        match (r.kind.as_str(), &mut *state) {
            ("hello", State::New) => {
                ensure(r.group.is_none())?;
                let mut f = Fields::decode(&r.body)?;
                let client = f.fixed(1)?;
                ensure(f.array(2)? == [Uint(1)])?;
                f.finish()?;
                let mut nonce = [0; 32];
                getrandom::fill(&mut nonce).map_err(|_| wire::Invalid)?;
                let c = Challenge {
                    client,
                    nonce,
                    expires: now + 60_000,
                };
                let body = pack(vec![(1, Bytes(c.signed(&self.signing)))]);
                *state = State::Challenged(c);
                Ok(("challenge", body))
            }
            ("auth" | "pending.status" | "pending.cancel", State::Challenged(_)) => {
                let State::Challenged(c) = std::mem::replace(state, State::Closed) else {
                    unreachable!()
                };
                let proof = Proof::verify(r, c, now)?;
                ensure(proof.actor() != self.signing.public_key())?;
                let body = match proof.login() {
                    Login::Creator => {
                        ensure(proof.actor() == self.creator)?;
                        pack(vec![(7, text("creator"))])
                    }
                    Login::Join { .. } => {
                        ensure(proof.actor() != self.creator)?;
                        let p = self.store.request_join(&proof, now)?;
                        return Ok((
                            "pending",
                            pack(vec![(1, bytes(&p.id)), (2, Uint(p.expires))]),
                        ));
                    }
                    Login::PendingStatus(id) | Login::PendingCancel(id) => {
                        ensure(proof.actor() != self.creator)?;
                        let outcome = match self.store.pending_request(&proof, now)? {
                            PendingState::Pending => "pending",
                            PendingState::Closed => "closed",
                            PendingState::Approved => "approved",
                        };
                        // Consume the challenge and close without a member session.
                        return Ok(("ok", pack(vec![(1, bytes(id)), (2, text(outcome))])));
                    }
                    Login::Open => {
                        ensure(proof.actor() != self.creator)?;
                        let view = self.store.remote(&proof)?.view()?;
                        let people = view.people.ok_or(wire::Invalid)?;
                        let me = people
                            .members
                            .iter()
                            .find(|m| m.id == people.me)
                            .ok_or(wire::Invalid)?;
                        pack(vec![
                            (1, bytes(&me.id)),
                            (2, text(&me.role)),
                            (3, bytes(&people.device)),
                            (4, Uint(1)),
                            (5, Uint(1)),
                            (6, Uint(view.revision)),
                            (7, text("standalone")),
                        ])
                    }
                };
                *state = State::Active {
                    proof,
                    channel_cursor: None,
                };
                Ok(("ok", body))
            }
            (
                kind,
                State::Active {
                    proof,
                    channel_cursor,
                },
            ) if proof.group() == r.group => {
                if matches!(proof.login(), Login::Creator) {
                    ensure(kind == "command")?;
                    let signed = single(&r.body)?;
                    let created = self
                        .store
                        .create_signed(proof, self.creator, &signed, now)?;
                    return Ok((
                        "ok",
                        pack(vec![
                            (1, bytes(&created.group)),
                            (2, bytes(&created.owner)),
                            (3, bytes(&created.general)),
                            (4, Uint(1)),
                        ]),
                    ));
                }
                let session = self.store.remote(proof)?;
                let body = match kind {
                    "channel.list" | "group.roster" => {
                        let (list, after, limit) = List::parse(kind, &r.body)?;
                        match list {
                            List::Channels => {
                                // Only the last continuation issued to this authenticated socket
                                // can be stale. Any other cursor must pass live visibility checks.
                                let page = match channel_cursor.take() {
                                    Some((id, revision)) if after == Some(id) => {
                                        session.resume_channel_list(id, limit, revision)?
                                    }
                                    _ => session.channel_list(after, limit)?,
                                };
                                *channel_cursor = page.next.map(|id| (id, page.revision));
                                page.encode()
                            }
                            List::Members => session.members(after, limit)?.encode(),
                            List::Bots => session.bots(after, limit)?.encode(),
                        }
                    }
                    "channel.info" => session
                        .channel_info(ChannelInfo::target(&r.body)?)?
                        .encode(),
                    "group.info" => {
                        Fields::decode(&r.body)?.finish()?;
                        let view = session.view()?;
                        let people = view.people.ok_or(wire::Invalid)?;
                        pack(vec![
                            (1, Text(people.name)),
                            (2, Uint(view.revision)),
                            (3, Uint(0)), // No automatic retention cutoff.
                            (4, Uint(u64::from(people.members_can_add_channels))),
                            (5, Uint(u64::from(people.members_can_invite))),
                        ])
                    }
                    "command" | "status" => {
                        let signed = single(&r.body)?;
                        let (receipt, action) = if kind == "status" {
                            session.command_status(&signed)?
                        } else {
                            session.apply_signed(&signed, now)?
                        };
                        let rev = Uint(receipt.revision);
                        match action {
                            Action::Invite(t) => {
                                pack(vec![(1, bytes(&receipt.id)), (2, Uint(t)), (3, rev)])
                            }
                            Action::Private(_)
                            | Action::CreateChannel(_)
                            | Action::UpdateChannel(..) => {
                                pack(vec![(1, rev), (2, bytes(&receipt.id))])
                            }
                            _ => pack(vec![(1, rev)]),
                        }
                    }
                    "pending.list" => {
                        let mut f = Fields::decode(&r.body)?;
                        let after = optional_id(&mut f, 1)?;
                        let limit = count(&mut f, 2)?;
                        f.finish()?;
                        let pending = session.pending(now, after, limit)?;
                        let mut result = Vec::new();
                        if let Some(last) = pending.last() {
                            result.push((2, bytes(&last.id)))
                        }
                        let rows = pending
                            .into_iter()
                            .map(|p| {
                                Map(vec![
                                    (1, bytes(&p.id)),
                                    (2, text("join")),
                                    (3, Text(p.display)),
                                    (4, key(p.applicant)),
                                    (6, Uint(p.expires)),
                                ])
                            })
                            .collect();
                        result.push((1, Array(rows)));
                        pack(result)
                    }
                    "send" => {
                        let ack = session.send(&single(&r.body)?, now)?;
                        pack(vec![
                            (1, bytes(&ack.id)),
                            (2, Uint(ack.seq)),
                            (3, Uint(ack.seq)),
                            (4, Uint(ack.committed)),
                        ])
                    }
                    "history" => {
                        let mut f = Fields::decode(&r.body)?;
                        let channel = f.fixed(1)?;
                        let before = match f.optional(2) {
                            None => None,
                            Some(Uint(n)) if n <= wire::MAX => Some(n),
                            _ => return Err(wire::Invalid.into()),
                        };
                        let limit = count(&mut f, 3)?;
                        f.finish()?;
                        let page = session.history(channel, before, limit)?;
                        let mut result = vec![(3, Uint(page.head)), (4, Uint(1))];
                        if let Some(row) = page.rows.last().filter(|r| r.seq > 1) {
                            result.push((2, Uint(row.seq)))
                        }
                        let rows = page
                            .rows
                            .into_iter()
                            .map(|r| {
                                Map(vec![
                                    (1, Uint(r.seq)),
                                    (2, Uint(r.committed)),
                                    (3, Bytes(r.signed)),
                                ])
                            })
                            .collect();
                        result.push((1, Array(rows)));
                        pack(result)
                    }
                    _ => return Err(wire::Invalid.into()),
                };
                Ok(("ok", body))
            }
            _ => Err(wire::Invalid.into()),
        }
    }
}
