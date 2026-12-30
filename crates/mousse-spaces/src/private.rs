//! `private.*` requests from an authenticated member socket (stage 4 draft).
//!
//! Every kind is refused with `access_denied` unless the private gate is
//! open. The server never sees plaintext: only signed ciphertext, and key
//! records whose signature and addressing it checks but cannot open.
//!
//! S1: a reply (a start's first one included) is stored only once the
//! Group's keeper, through its open gate, committed it as a send to every
//! reader and bot of the epoch at the confirmed head; the store keeps the
//! receipt with it. Without that it is `unconfirmed` and nothing is stored.
//! Entries and rows are served only after the gate clears the caller's own
//! membership on a fresh head proof (present, removal not pending).
use crate::local::Mode;
use spaces_core::{
    wire::{
        self,
        private::{
            Add, Advance, Changed, Conversation, Declare, DeviceAbilities, DeviceKey, DeviceKeys,
            Devices, Enroll, Enrolled, Entry, List, Listing, Open, Opened, Rekey, Remove, Replier,
            Send as Reply, Sent, Start,
        },
    },
    Id, PublicKey,
};
use spaces_store::{EpochKey, RemoteSession};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Room for the reply's framing.
const ROOM: usize = wire::FRAME - 1024;

/// A key record that does not decode, verify, or name this conversation and epoch.
#[derive(Debug)]
pub(crate) struct InvalidRecord;
impl std::fmt::Display for InvalidRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid_record")
    }
}
impl std::error::Error for InvalidRecord {}

/// Private work is open: in a local-authority Group always (the store
/// checks everything live), elsewhere only through the open keeper gate.
fn open_gate(mode: Mode<'_>) -> Result<()> {
    if matches!(mode, Mode::Local(_)) || crate::gate::enabled() {
        Ok(())
    } else {
        Err(spaces_store::Error::from(spaces_core::Error::Denied).into())
    }
}

/// The gate for this caller's device, asked by the store inside the
/// transaction that serves anything (D5: no check-then-release window).
fn gate_for(
    session: &RemoteSession<'_>,
    device: groups_log::DeviceId,
) -> Result<crate::gate::GateReader> {
    let (group, _) = session.private_reader()?;
    Ok(crate::gate::GateReader { group, device })
}

/// In a local-authority Group the store's own live checks, inside the same
/// transaction (reader membership, epoch, readers), are the authority.
struct LocalReader;
impl spaces_store::Authority for LocalReader {
    fn reader(&mut self, _member: Id) -> std::result::Result<(), spaces_store::Refused> {
        Ok(())
    }
}

/// The authority the store asks inside its transaction: this server's live
/// state in a local Group, the keeper gate otherwise.
fn reader_for(
    session: &RemoteSession<'_>,
    device: groups_log::DeviceId,
    mode: Mode<'_>,
) -> Result<Box<dyn spaces_store::Authority>> {
    Ok(match mode {
        Mode::Local(_) => Box::new(LocalReader),
        Mode::Keeper => Box::new(gate_for(session, device)?),
    })
}

/// The gate clears the caller on `device` for `group` now. In a
/// local-authority Group the store's own live checks, in each request's
/// transaction, are the authority.
fn cleared(
    session: &RemoteSession<'_>,
    device: groups_log::DeviceId,
    mode: Mode<'_>,
) -> Result<()> {
    let (group, member) = session.private_reader()?;
    if matches!(mode, Mode::Local(_)) {
        return Ok(());
    }
    crate::gate::private_allowed(group, member, device).map_err(|e| {
        let refused: spaces_store::Error = match e {
            groups_log::Error::NotAllowed => spaces_core::Error::Denied.into(),
            _ => spaces_store::Error::Unconfirmed,
        };
        refused.into()
    })
}

/// Run `f` with the Group's releaser: this server's local authority, or
/// the keeper gate's (none while it is shut).
pub(crate) fn releasing<T>(
    mode: Mode<'_>,
    group: Id,
    f: impl FnOnce(Option<&mut dyn spaces_store::Releaser>) -> T,
) -> T {
    match mode {
        Mode::Local(signing) => f(Some(&mut crate::local::LocalAuthority { signing })),
        Mode::Keeper => {
            let mut keeper = crate::gate::confirm_for(group);
            f(keeper
                .as_mut()
                .map(|k| k as &mut dyn spaces_store::Releaser))
        }
    }
}

fn fits(body: Vec<u8>) -> Result<Vec<u8>> {
    // Refused rather than cut short.
    if body.len() > ROOM {
        return Err(spaces_store::Error::from(spaces_core::Error::Limit).into());
    }
    Ok(body)
}

/// Whom `record` was sealed for, once it is signed and names this Group,
/// conversation and epoch. The store checks they are the readers and bots,
/// and that the devices it was sealed to are exactly theirs. An epoch
/// abilities record must be signed by the key record's author and name
/// exactly this record and its devices; the store checks every device has
/// its abilities.
fn sealed_for(
    group: Id,
    id: Id,
    epoch: u64,
    record: Vec<u8>,
    abilities: Option<Vec<u8>>,
) -> Result<EpochKey> {
    let r = spaces_seal::KeyRecord::decode(&record).map_err(|_| InvalidRecord)?;
    r.verify().map_err(|_| InvalidRecord)?;
    if r.group != group || r.conversation != id || r.epoch != epoch {
        return Err(InvalidRecord.into());
    }
    let devices: Vec<Vec<u8>> = r
        .sealed
        .iter()
        .map(|(device, _)| device.as_bytes().to_vec())
        .collect();
    let abilities = match abilities {
        None => None,
        Some(signed) => {
            let e = wire::private::epoch_abilities(&signed, group, r.author)
                .map_err(|_| InvalidRecord)?;
            if !e.matches(id, epoch, &record, &devices) {
                return Err(InvalidRecord.into());
            }
            Some(spaces_store::EpochMark {
                signed,
                required: e.abilities,
            })
        }
    };
    Ok(EpochKey {
        readers: r.readers,
        bots: r.bots,
        devices,
        record,
        abilities,
    })
}

/// An epoch abilities record only from a connection that declared
/// `sealed-unbounded-v1`.
fn capable(abilities: bool, features: crate::dispatch::Features) -> Result<()> {
    if abilities && !features.sealed_unbounded {
        return Err(wire::Invalid.into());
    }
    Ok(())
}

pub(crate) fn list(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    device: groups_log::DeviceId,
    body: &[u8],
) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = List::decode(body)?;
    let mut reader = reader_for(session, device, mode)?;
    let conversations = session
        .private_list(r.channel, Some(reader.as_mut()))?
        .into_iter()
        .map(|row| Conversation {
            id: row.id,
            channel: row.channel,
            under: row.under,
            starter: row.starter,
            head: row.head,
            floor: row.floor,
            count: row.count,
            unread: row.unread,
            last: row.last,
            repliers: row
                .repliers
                .into_iter()
                .map(|r| match r {
                    spaces_store::Replier::Member(member) => Replier { member, bot: None },
                    spaces_store::Replier::Bot { bot, member } => Replier {
                        member,
                        bot: Some(bot),
                    },
                })
                .collect(),
            reads_from: row.reads_from,
            readers: row.readers,
            bots: row.bots,
            epoch: row.epoch,
            audience_version: row.audience_version,
        })
        .collect();
    fits(Listing { conversations }.encode())
}

pub(crate) fn start(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    features: crate::dispatch::Features,
    group: Id,
    body: &[u8],
) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = Start::decode(body)?;
    capable(r.abilities.is_some(), features)?;
    let key = sealed_for(group, r.id, r.epoch, r.record, r.abilities)?;
    // The bots chosen are the bots the key was sealed for.
    if r.epoch != 1 || key.bots != r.bots {
        return Err(InvalidRecord.into());
    }
    // Released to every reader and bot, by the keeper or locally, or
    // nothing is stored.
    let seq = releasing(mode, group, |releaser| {
        session.private_start(r.id, r.channel, r.under, &r.with, &r.first, &key, releaser)
    })?;
    Ok(Sent { seq }.encode())
}

pub(crate) fn send(session: &RemoteSession<'_>, mode: Mode<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = Reply::decode(body)?;
    let (group, _) = session.private_reader()?;
    let seq = releasing(mode, group, |releaser| {
        session.private_send(r.id, r.epoch, &r.signed, releaser)
    })?;
    Ok(Sent { seq }.encode())
}

/// `private.find`: where a reply is, among the conversations the caller
/// reads. Gated exactly as `private.open`: refused unless private release
/// is allowed for this device now.
pub(crate) fn find(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    device: groups_log::DeviceId,
    body: &[u8],
) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = wire::private::Find::decode(body)?;
    cleared(session, device, mode)?;
    let at = session.private_find(r.message)?;
    Ok(wire::private::Located { at }.encode())
}

pub(crate) fn open(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    features: crate::dispatch::Features,
    device: groups_log::DeviceId,
    body: &[u8],
) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = Open::decode(body)?;
    let mut reader = reader_for(session, device, mode)?;
    let page = session.private_open(r.id, r.after, Some(reader.as_mut()))?;
    let mut opened = Opened {
        entries: page
            .entries
            .into_iter()
            .map(|e| Entry {
                seq: e.seq,
                signed: e.signed,
                epoch: e.epoch,
            })
            .collect(),
        // Epoch abilities records only to a connection that reads them.
        abilities: page
            .keys
            .iter()
            .filter(|_| features.sealed_unbounded)
            .filter_map(|k| k.abilities.clone())
            .collect(),
        records: page.keys.into_iter().map(|k| k.record).collect(),
        head: page.head,
        floor: page.floor,
    };
    // Cut the oldest-first page to one frame; the reader asks again after
    // its last seq while that is below `head`. Key records are never cut.
    let mut body = opened.encode();
    while body.len() > ROOM && opened.entries.len() > 1 {
        let keep = opened.entries.len() / 2;
        opened.entries.truncate(keep);
        body = opened.encode();
    }
    fits(body)
}

/// `private.keys`: the key records of one conversation this reader may use,
/// for the epochs past its cursor, filled to the frame. Its reader checks
/// are those of `private.open`, on every page.
pub(crate) fn keys(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    features: crate::dispatch::Features,
    device: groups_log::DeviceId,
    body: &[u8],
) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = wire::private::Keys::decode(body)?;
    let mut reader = reader_for(session, device, mode)?;
    let take = usize::try_from(r.limit)?;
    let after = r.after.unwrap_or(0);
    let (keys, next) = session.private_keys_after(r.id, after, take, Some(reader.as_mut()))?;
    let mut records: Vec<wire::private::EpochRecord> = Vec::new();
    let mut total = 64;
    let mut cut = None;
    for k in keys {
        let record = wire::private::EpochRecord {
            epoch: k.epoch,
            record: k.record,
            // Epoch abilities records only to a connection that reads them.
            abilities: k.abilities.filter(|_| features.sealed_unbounded),
        };
        let item = wire::private::key_item(&record);
        let size = mousse_net_core::cbor::encode(&item).len();
        // Filled only as far as the frame holds; the page then goes on
        // past its last record.
        if !records.is_empty() && total + size > ROOM {
            cut = records.last().map(|r| r.epoch);
            break;
        }
        total += size;
        records.push(record);
    }
    let page = wire::private::KeysPage {
        records,
        next: cut.or(next),
    };
    fits(page.encode())
}

pub(crate) fn add(session: &RemoteSession<'_>, mode: Mode<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = Add::decode(body)?;
    let epoch = session.private_add(r.id, r.member)?;
    Ok(Changed { epoch }.encode())
}

/// `private.advance`: move a conversation whose sealed current epoch lacks
/// the abilities the next send needs to a new epoch, once every reader's
/// device has them in effect (the store checks the caller reads it now).
pub(crate) fn advance(session: &RemoteSession<'_>, mode: Mode<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = Advance::decode(body)?;
    let epoch = session.private_advance(r.id, r.epoch, &r.abilities)?;
    Ok(Changed { epoch }.encode())
}

pub(crate) fn remove(session: &RemoteSession<'_>, mode: Mode<'_>, body: &[u8]) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = Remove::decode(body)?;
    let epoch = session.private_remove(r.id, r.member)?;
    Ok(Changed { epoch }.encode())
}

pub(crate) fn rekey(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    features: crate::dispatch::Features,
    group: Id,
    body: &[u8],
) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = Rekey::decode(body)?;
    capable(r.abilities.is_some(), features)?;
    let key = sealed_for(group, r.id, r.epoch, r.record, r.abilities)?;
    session.private_rekey(r.id, r.epoch, &key)?;
    Ok(Changed { epoch: r.epoch }.encode())
}

/// Device keys of the members named who may read `place` (a channel, or a
/// conversation the caller reads); a bot resolves to its owner's devices.
/// Each device's abilities go only to a connection that declared
/// `sealed-unbounded-v1`: older decoders refuse the extra fields.
pub(crate) fn devices(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    features: crate::dispatch::Features,
    body: &[u8],
) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let (r, page): (Devices, _) = wire::private::DevicesPage::parse(body)?;
    // The place is a conversation the caller reads, or else a channel.
    let listed = match session.private_devices(
        spaces_store::PrivatePlace::Conversation(r.place),
        &r.members,
    ) {
        Ok(listed) => listed,
        Err(_) => {
            session.private_devices(spaces_store::PrivatePlace::Channel(r.place), &r.members)?
        }
    };
    let mut devices = listed
        .into_iter()
        .map(|d| {
            let seal = PublicKey::from_sec1(&d.seal_key).map_err(|_| wire::Invalid)?;
            Ok(DeviceKey {
                member: d.member,
                device: d.device,
                seal,
                proof: d.proof,
                abilities: d.abilities.filter(|_| features.sealed_unbounded).map(|a| {
                    DeviceAbilities {
                        declaration: a.declaration,
                        effective: a.effective,
                    }
                }),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // An older client reads the whole list in one reply.
    let Some((after, limit)) = page else {
        return fits(DeviceKeys { devices }.encode());
    };
    devices.sort_unstable_by_key(|d| (d.member, d.device));
    devices.dedup_by_key(|d| (d.member, d.device));
    // Keyset: past the cursor by (member, device), never by position, so a
    // device added or removed between pages moves no other.
    devices.retain(|d| after.is_none_or(|a| (d.member, d.device) > a));
    let more = devices.len() as u64 > limit;
    devices.truncate(limit as usize);
    let rows = devices
        .iter()
        .map(|d| (d.member, wire::private::device_item(d)))
        .collect();
    // Filled only as far as the frame holds; a short page says more follow.
    let (rows, cut) = crate::dispatch::fill(rows, ROOM);
    let mut fields = vec![(1, wire::Value::Array(rows))];
    if more || cut.is_some() {
        fields.push((2, wire::Value::Uint(1)));
    }
    Ok(wire::pack(fields))
}

/// Keep the caller device's seal key once its proof checks: signed by this
/// device, for this Group, naming this seal key. The store checks the member
/// named is the caller and the device is theirs and active.
pub(crate) fn enroll(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    group: Id,
    device: PublicKey,
    body: &[u8],
) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = Enroll::decode(body)?;
    let member = wire::private::enrolled_member(&r.proof, group, device, r.key)
        .map_err(|_| spaces_store::Error::from(spaces_core::Error::Denied))?;
    // The proof names this caller's member; the store writes only the
    // caller's own device row.
    let _ = member;
    session.private_enroll(r.key.as_bytes(), &r.proof)?;
    Ok(Enrolled.encode())
}

/// `private.abilities`: keep the caller device's abilities declaration once
/// it checks: signed by this device, for this Group, with sorted names. The
/// store checks it names the caller and the seal key this device enrolled,
/// and that its counter is above the last one kept (`stale_revision`).
pub(crate) fn declare(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    group: Id,
    device: PublicKey,
    body: &[u8],
) -> Result<Vec<u8>> {
    open_gate(mode)?;
    let r = Declare::decode(body)?;
    let d = wire::private::declared(&r.declaration, group, device)
        .map_err(|_| spaces_store::Error::from(spaces_core::Error::Denied))?;
    session.private_declare(
        d.seal.as_bytes(),
        d.member,
        &r.declaration,
        d.counter,
        &d.abilities,
    )?;
    Ok(Enrolled.encode())
}

/// Bot key bindings serve local-authority Groups only: a keeper-named
/// Group takes keys through its confirmed log instead.
fn local_only(mode: Mode<'_>) -> Result<()> {
    if matches!(mode, Mode::Local(_)) {
        Ok(())
    } else {
        Err(spaces_store::Error::from(spaces_core::Error::Denied).into())
    }
}

/// `bot.bind`: keep the caller's runner-signed binding of its own enabled
/// bot's key. The store checks the proof against this Group, the caller's
/// device and member, and the bot's registered key and runner.
pub(crate) fn bot_bind(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    body: &[u8],
) -> Result<Vec<u8>> {
    local_only(mode)?;
    let r = wire::bot_keys::Bind::decode(body)?;
    session.bot_bind(r.bot, &r.proof)?;
    Ok(Enrolled.encode())
}

/// `bot.keys`: the current bindings of bots the caller sees in a channel.
/// Readers check each against its owner's devices themselves.
pub(crate) fn bot_keys(
    session: &RemoteSession<'_>,
    mode: Mode<'_>,
    body: &[u8],
) -> Result<Vec<u8>> {
    local_only(mode)?;
    let r = wire::bot_keys::Lookup::decode(body)?;
    let bots = session
        .bot_keys(r.place, &r.bots)?
        .into_iter()
        .map(|b| wire::bot_keys::BotKey {
            bot: b.bot,
            owner: b.owner,
            key: b.key,
            runner: b.runner,
            proof: b.proof,
        })
        .collect();
    fits(wire::bot_keys::BotKeys { bots }.encode())
}

#[cfg(test)]
mod bot_key_tests {
    use super::*;

    #[test]
    fn bot_keys_serve_local_authority_only_whatever_the_keeper_gate() {
        let key = spaces_store::SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        assert!(local_only(Mode::Local(&key)).is_ok());
        // A keeper-named Group is refused even where the keeper gate is open.
        assert!(local_only(Mode::Keeper).is_err());
    }
}

#[cfg(test)]
mod epoch_tests {
    use super::*;
    use spaces_core::wire::private::{sign_epoch, SEALED_UNBOUNDED};
    use spaces_store::SoftwareKey;

    fn key(n: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    /// A key record of epoch 2 by key 1, sealed to the seal keys 5 and 6.
    fn record(group: Id, conv: Id) -> (Vec<u8>, Vec<Vec<u8>>) {
        let seals = [key(5).public_key(), key(6).public_key()];
        let conversation_key = spaces_seal::ConversationKey::generate().unwrap();
        let r = spaces_seal::seal(
            &conversation_key,
            group,
            conv,
            2,
            &[[4; 16]],
            &[],
            &seals,
            &key(1),
        )
        .unwrap();
        let devices = r
            .sealed
            .iter()
            .map(|(d, _)| d.as_bytes().to_vec())
            .collect();
        (r.encode(), devices)
    }

    #[test]
    fn an_epoch_record_must_name_its_key_record_devices_and_author() {
        let (group, conv) = ([7; 16], [3; 16]);
        let (raw, devices) = record(group, conv);
        let need = vec![SEALED_UNBOUNDED.to_owned()];
        let signed = |by: u8, record: &[u8], devices: &[Vec<u8>]| {
            sign_epoch(&key(by), group, conv, 2, record, &need, devices).unwrap()
        };
        // None: a legacy epoch, as before.
        let legacy = sealed_for(group, conv, 2, raw.clone(), None).unwrap();
        assert_eq!(legacy.abilities, None);
        // By the key record's author, for exactly it and its devices.
        let good = signed(1, &raw, &devices);
        let capable_key = sealed_for(group, conv, 2, raw.clone(), Some(good.clone())).unwrap();
        assert_eq!(
            capable_key.abilities,
            Some(spaces_store::EpochMark {
                signed: good,
                required: need.clone(),
            })
        );
        // Another author, key record or device list: refused.
        for bad in [
            signed(2, &raw, &devices),
            signed(1, &[1, 2, 3], &devices),
            signed(1, &raw, &devices[..1]),
        ] {
            assert!(sealed_for(group, conv, 2, raw.clone(), Some(bad)).is_err());
        }
        // Only from a connection that declared `sealed-unbounded-v1`.
        let mut features = crate::dispatch::Features::default();
        assert!(capable(false, features).is_ok());
        assert!(capable(true, features).is_err());
        features.sealed_unbounded = true;
        assert!(capable(true, features).is_ok());
    }
}
