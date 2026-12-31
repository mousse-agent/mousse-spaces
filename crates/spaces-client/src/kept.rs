//! One signed-in connection of one device to one Group, kept between requests.
//!
//! [`Kept`] is the place for it. A [`Client`] takes the connection out and,
//! once it is dropped, puts it back, unless an answer on it is missing, only
//! half read or was an error. Whoever finds the place empty signs in on a
//! connection of its own, so nothing ever waits for one.
//!
//! The server checks access on every request, so nothing it says rests on the
//! sign-in: after a removal the next request is refused.
use crate::{transport::Transport, Address, Client, Endpoint, Error, Result, SpaceSigner};
use spaces_core::{
    wire::{self, count, pack, Fields, Value::Bytes},
    Id, PublicKey,
};
use std::{
    future::Future,
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot, watch};

/// How long to wait for the kept connection to be handed out. Only a pass
/// being renewed on it right now takes any time.
const HANDOVER: Duration = Duration::from_secs(1);

/// The place for one connection. Its owner keeps it with the device and the
/// Group it is for, one for each. Dropping it closes the connection, and one
/// that is out then has no place to go back to.
#[derive(Default)]
pub struct Kept(Arc<Place>);

#[derive(Default)]
struct Place {
    /// The way to the task that holds the connection. Dropping it ends the task.
    orders: Mutex<Option<mpsc::UnboundedSender<Order>>>,
    all: Connections,
}

/// Whether connections are kept at all, for the places made with it
/// ([`Kept::among`]). They are until the host says otherwise.
#[derive(Clone)]
pub struct Connections(Arc<watch::Sender<bool>>);

impl Default for Connections {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(true)))
    }
}

impl Connections {
    /// With `false`, close every kept connection now and keep none from here
    /// on: one that is in use closes when its client is done with it. With
    /// `true`, keep them again. Waits for nothing.
    pub fn keep(&self, keep: bool) {
        self.0
            .send_if_modified(|now| std::mem::replace(now, keep) != keep);
    }
}

pub type SigningIn<'a, K> = Pin<Box<dyn Future<Output = Result<Client<'a, K>>> + Send + 'a>>;

/// Signs in to one Group for the client that lost its kept connection.
pub trait SignIn<K: SpaceSigner + ?Sized>: Sync {
    fn sign_in(&self) -> SigningIn<'_, K>;
}

/// What a sign-in said, which stays so for the whole connection.
#[derive(Clone)]
pub(crate) struct Facts {
    pub(crate) address: Address,
    pub(crate) server: PublicKey,
    pub(crate) device: PublicKey,
    pub(crate) group: Id,
    pub(crate) member: Id,
    pub(crate) device_id: Id,
    pub(crate) revision: u64,
    /// As in [`Client`], of the pass last shown on this connection.
    pub(crate) pass_schedule: Option<(u64, u64)>,
}

struct Held {
    transport: Transport,
    facts: Facts,
}

/// What is asked of the task that holds a connection open meanwhile.
enum Order {
    /// Hand it out.
    Take(oneshot::Sender<Held>),
    /// Show the server a newer pass.
    Renew(Vec<u8>),
}

impl Place {
    fn swap(
        &self,
        orders: Option<mpsc::UnboundedSender<Order>>,
    ) -> Option<mpsc::UnboundedSender<Order>> {
        std::mem::replace(
            &mut *self.orders.lock().unwrap_or_else(|e| e.into_inner()),
            orders,
        )
    }

    fn put(&self, held: Held) {
        // Without a runtime nothing could hold it open.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut keep = self.all.0.subscribe();
        if !*keep.borrow_and_update() {
            return;
        }
        let (orders, received) = mpsc::unbounded_channel();
        runtime.spawn(async move {
            tokio::select! {
                biased;
                _ = keep.changed() => {}
                () = hold(held, received) => {}
            }
        });
        // Of two that were out at once the last one stays.
        self.swap(Some(orders));
    }
}

impl Kept {
    /// A place whose connection is kept only while `all` are.
    pub fn among(all: &Connections) -> Self {
        Self(Arc::new(Place {
            orders: Mutex::default(),
            all: all.clone(),
        }))
    }

    /// Close the connection.
    pub fn close(&self) {
        self.0.swap(None);
    }

    /// Show the server a newer pass on the kept connection, so that it does
    /// not end with the old one. If it is refused the connection is closed,
    /// and the next request signs in.
    pub fn renew(&self, pass: Vec<u8>) {
        let orders = self.0.orders.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(orders) = orders.as_ref() {
            let _ = orders.send(Order::Renew(pass));
        }
    }

    /// The kept connection, if it is one of `device` to `group` at `endpoint`
    /// and offers what a new one would.
    pub async fn take<'a, K: SpaceSigner + ?Sized>(
        &self,
        endpoint: &Endpoint,
        device: &'a K,
        group: Id,
        again: &'a dyn SignIn<K>,
    ) -> Option<Client<'a, K>> {
        let orders = self.0.swap(None)?;
        let (to, held) = oneshot::channel();
        orders.send(Order::Take(to)).ok()?;
        let held = tokio::time::timeout(HANDOVER, held).await.ok()?.ok()?;
        let Held {
            mut transport,
            facts,
        } = held;
        let same = facts.address == endpoint.address
            && facts.server == endpoint.server
            && facts.device == device.public_key()
            && facts.group == group
            && transport.offers_all()
            && transport.taken();
        same.then(|| Client {
            device,
            group,
            server: facts.server,
            member: facts.member,
            device_id: facts.device_id,
            revision: facts.revision,
            current: false,
            reused: true,
            renewal: None,
            pass_schedule: facts.pass_schedule,
            again: Some(again),
            transport: Lent {
                transport: Some(transport),
                home: Some((Arc::downgrade(&self.0), facts)),
            },
        })
    }
}

/// Hold a connection open until it is taken or lost, or its place is gone.
async fn hold(mut held: Held, mut orders: mpsc::UnboundedReceiver<Order>) {
    loop {
        tokio::select! {
            biased;
            order = orders.recv() => match order {
                None => return,
                Some(Order::Take(to)) => {
                    let _ = to.send(held);
                    return;
                }
                Some(Order::Renew(pass)) => {
                    if held.renew(pass).await.is_err() {
                        return;
                    }
                }
            },
            () = held.transport.idle() => return,
        }
    }
}

impl Held {
    async fn renew(&mut self, pass: Vec<u8>) -> Result<()> {
        let next = crate::renew::schedule(&pass)?;
        // The server takes only a pass that ends later than the last one.
        if self.facts.pass_schedule.is_some_and(|last| next.0 > last.0) {
            let body = pack(vec![(1, Bytes(pass))]);
            let mut f = self.transport.exchange("reauth", body, "ok").await?;
            count(&mut f, 1)?;
            f.finish()?;
            self.facts.pass_schedule = Some(next);
        }
        Ok(())
    }
}

/// The connection of one client, and where it goes back to.
pub(crate) struct Lent {
    /// Taken out only by [`Self::into_inner`] and on drop.
    transport: Option<Transport>,
    home: Option<(Weak<Place>, Facts)>,
}

impl From<Transport> for Lent {
    /// A connection that goes nowhere back.
    fn from(transport: Transport) -> Self {
        Self {
            transport: Some(transport),
            home: None,
        }
    }
}

impl Lent {
    /// For a use that never gives it back, such as a watch.
    pub(crate) fn into_inner(mut self) -> Transport {
        self.home = None;
        self.transport.take().expect("a lent connection")
    }

    /// The server took a newer pass on it.
    pub(crate) fn renewed(&mut self, schedule: (u64, u64)) {
        if let Some((_, facts)) = &mut self.home {
            facts.pass_schedule = Some(schedule);
        }
    }
}

impl Deref for Lent {
    type Target = Transport;
    fn deref(&self) -> &Transport {
        self.transport.as_ref().expect("a lent connection")
    }
}

impl DerefMut for Lent {
    fn deref_mut(&mut self) -> &mut Transport {
        self.transport.as_mut().expect("a lent connection")
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        let (Some(transport), Some((place, facts))) = (self.transport.take(), self.home.take())
        else {
            return;
        };
        if let Some(place) = place.upgrade().filter(|_| transport.settled()) {
            place.put(Held { transport, facts });
        }
    }
}

/// The requests that only read. One of them may be asked again after a lost
/// connection: the server did nothing for the first. Everything else, a kind
/// not named here too, is sent once.
fn reads(kind: &str) -> bool {
    matches!(
        kind,
        "approval.lookup"
            | "body.read"
            | "bot.keys"
            | "bot.pending"
            | "channel.info"
            | "channel.list"
            | "channel.roster"
            | "channel.unread"
            | "device.list"
            | "file.read"
            | "group.info"
            | "group.roster"
            | "log.head"
            | "log.since"
            | wire::messages::GET
            | wire::messages::LIST
            | wire::messages::REACTIONS
            | wire::pictures::READ
            | "owner.current"
            | "owner.load"
            | "owner.lookup"
            | "pending.list"
            | "private.devices"
            | "private.find"
            | "private.list"
            | "private.open"
            | "right.read"
            | "role.list"
    )
}

impl<'a, K: SpaceSigner + ?Sized> Client<'a, K> {
    /// Put this new connection into `kept` once the client is done with it.
    /// `again` signs in for a later client that finds it lost.
    pub fn keep(mut self, kept: &Kept, endpoint: &Endpoint, again: &'a dyn SignIn<K>) -> Self {
        // One that offers less, to a server that refused the full list this
        // once, would go on offering less.
        if self.transport.offers_all() {
            let facts = Facts {
                address: endpoint.address.clone(),
                server: self.server,
                device: self.device.public_key(),
                group: self.group,
                member: self.member,
                device_id: self.device_id,
                revision: self.revision,
                pass_schedule: self.pass_schedule,
            };
            self.transport.home = Some((Arc::downgrade(&kept.0), facts));
            self.again = Some(again);
        }
        self
    }

    /// When the pass last shown on this connection ends (Unix ms), on a
    /// hosted server.
    pub fn pass_ends(&self) -> Option<u64> {
        self.pass_schedule.map(|(end, _)| end)
    }

    /// Send one request and read its answer.
    ///
    /// The first one on a kept connection may find it lost: nothing is heard
    /// on it. Then a read is asked again on a new one, once. Anything else is
    /// sent only after the server was heard ([`Self::ready`]), so it is never
    /// sent twice. A refusal is an answer.
    pub(crate) async fn ask(&mut self, kind: &str, body: Vec<u8>) -> Result<Fields> {
        if self.transport.unheard() && reads(kind) {
            match self.transport.ask_unheard(kind, body.clone()).await {
                Err(Error::Transport) if self.transport.unheard() => {
                    let ahead = self.transport.take_ahead();
                    self.sign_in_again().await?;
                    self.transport.ask_ahead(ahead).await;
                }
                answer => return answer,
            }
        }
        self.ready().await?.ask(kind, body).await
    }

    /// Hear the server on a kept connection, or sign in on a new one.
    pub(crate) async fn prove(&mut self) -> Result<()> {
        if self.transport.unheard() {
            match self.transport.prove().await {
                Err(Error::Transport) => self.sign_in_again().await?,
                heard => return heard,
            }
        }
        Ok(())
    }

    /// Go on with a new connection in place of a kept one.
    pub(crate) async fn sign_in_again(&mut self) -> Result<()> {
        let again = self.again.ok_or(Error::Transport)?;
        self.transport.home = None;
        let had_all = self.transport.server_changes;
        *self = again.sign_in().await?;
        // Whoever asks looked at the old one. The server may be older now.
        if had_all {
            self.whole_messages()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// A request that changes something, or that this client does not know, is
    /// never asked again by itself.
    #[test]
    fn only_what_reads_is_asked_again() {
        for kind in [
            "account.refresh",
            "account.register",
            "account.remove",
            "account.ticket",
            "command",
            "command.part",
            "file.begin",
            "file.part",
            "bot.bind",
            "group.genesis",
            "owner.append",
            "private.abilities",
            "private.add",
            "private.enroll",
            "private.rekey",
            "private.remove",
            "private.send",
            "private.start",
            "react",
            "read.advance",
            "reauth",
            "send",
            "status",
            "something.new",
        ] {
            assert!(!super::reads(kind), "{kind}");
        }
        assert!(super::reads(spaces_core::wire::messages::LIST));
    }
}
