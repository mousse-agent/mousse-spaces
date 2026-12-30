//! Private conversations under a channel message: who reads them, exact
//! counts for each reader, and epochs. Every change of readers or bots moves
//! a conversation to a new epoch; a send under an old one, or before the
//! current one has a key record, is refused and stores nothing. Key records
//! and replies are opaque bytes to the store.
use spaces_core::wire::owner::KeeperReceipt;
use spaces_core::{
    wire::{Challenge, Frame, Login, Message, Proof},
    Command::{self, *},
    Error::*,
    Id, Selection,
};
use spaces_store::{
    ConfirmError, EpochKey, Error as StoreError, Release, Releaser, Replier, Service, SoftwareKey,
};

/// The server's gate double: every reader is cleared.
struct Cleared;
impl spaces_store::Authority for Cleared {
    fn reader(&mut self, _: Id) -> Result<(), spaces_store::Refused> {
        Ok(())
    }
}

/// A keeper double that releases each send to exactly the readers asked.
struct Keeper;
impl Releaser for Keeper {
    fn release(&mut self, r: &Release) -> Result<Vec<u8>, ConfirmError> {
        Ok(KeeperReceipt {
            group: r.group,
            message: r.message,
            content: r.content,
            readers: r.readers.clone(),
            head: [0; 32],
            generation: 1,
            position: 0,
            signature: vec![0; 64],
        }
        .encode())
    }
}

fn key(b: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[b; 32]).unwrap()
}

fn proof(group: Id, device: &SoftwareKey, login: Login) -> Proof {
    let challenge = Challenge {
        client: [1; 32],
        nonce: [2; 32],
        expires: 60_000,
    };
    let id = [3; 16];
    let frame = Frame {
        kind: login.request_kind().into(),
        id,
        group: Some(group),
        body: login.body(&challenge, Some(group), id, device),
    };
    Proof::verify(&frame, challenge, 1).unwrap()
}

const MINA: u8 = 1;
const JO: u8 = 2;
const KIM: u8 = 4;
const BUILD: u8 = 10;
const NOTES: u8 = 11;

/// Atlas: Mina (owner), Jo, Kim; Jo's bots Build and Notes. Design has
/// Mina, Jo and Build.
struct Atlas {
    _root: tempfile::TempDir,
    store: Service,
    group: Id,
    general: Id,
    design: Id,
    owner: Id,
    jo: Id,
    kim: Id,
    build: Id,
}

fn atlas() -> Atlas {
    let root = tempfile::tempdir().unwrap();
    let mut store = Service::open(root.path()).unwrap();
    let g = store.create(&key(MINA), [1; 16], "Atlas", "Mina").unwrap();
    let mina = store.session(g.group, &key(MINA)).unwrap();
    let admit = |op, rev, n: u8, name: &str| {
        mina.apply(
            [op; 16],
            rev,
            Admit {
                display: name.into(),
                key: key(n).public_key(),
                admin: false,
            },
        )
        .unwrap()
        .id
    };
    let jo = admit(2, 1, JO, "Jo");
    let as_jo = store.session(g.group, &key(JO)).unwrap();
    let bot = |op, rev, n: u8, name: &str| {
        as_jo
            .apply(
                [op; 16],
                rev,
                RegisterBot {
                    name: name.into(),
                    key: key(n).public_key(),
                },
            )
            .unwrap()
            .id
    };
    let build = bot(3, 2, BUILD, "Build");
    bot(4, 3, NOTES, "Notes");
    let design = mina
        .apply(
            [5; 16],
            4,
            Command::Create(Selection {
                name: "Design".into(),
                members: vec![g.owner, jo],
                bots: vec![build],
            }),
        )
        .unwrap()
        .id;
    let kim = admit(6, mina.view().unwrap().revision, KIM, "Kim");
    Atlas {
        _root: root,
        store,
        group: g.group,
        general: g.general,
        design,
        owner: g.owner,
        jo,
        kim,
        build,
    }
}

fn denied<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(StoreError::Policy(Denied)))
}

fn readers_changed<T>(r: spaces_store::Result<T>) -> bool {
    matches!(r, Err(StoreError::ReadersChanged))
}

fn sorted(mut ids: Vec<Id>) -> Vec<Id> {
    ids.sort_unstable();
    ids.dedup();
    ids
}

impl Atlas {
    fn person(&self, n: u8) -> spaces_store::Session<'_> {
        self.store.session(self.group, &key(n)).unwrap()
    }
    fn bot(&self, n: u8) -> spaces_store::BotSession<'_> {
        self.store
            .bot(&proof(self.group, &key(n), Login::Bot))
            .unwrap()
    }
    fn apply(&self, n: u8, op: u8, command: Command) {
        let rev = self.person(MINA).view().unwrap().revision;
        self.person(n).apply([op; 16], rev, command).unwrap();
    }
    /// A channel message from Jo, to start conversations under.
    fn parent(&self, channel: Id, id: u8) {
        let raw = Message {
            group: self.group,
            channel,
            id: [id; 16],
            member: self.jo,
            author: key(JO).public_key(),
            created: 1,
            text: format!("Message {id}"),
        }
        .signed(&key(JO))
        .unwrap();
        self.person(JO).send_with(&raw, None, 1).unwrap();
    }
    /// A reply signed by key `n` as `member`, bound to conversation `conv`.
    /// Its text stands for ciphertext: the store never reads it.
    fn reply(&self, n: u8, member: Id, conv: Id, id: u8) -> Vec<u8> {
        Message {
            group: self.group,
            channel: conv,
            id: [id; 16],
            member,
            author: key(n).public_key(),
            created: 1,
            text: format!("sealed {id}"),
        }
        .signed(&key(n))
        .unwrap()
    }
    /// Start `conv` under message 1 of `channel` as `n` (`member`), sealing
    /// epoch 1 for `with`, the starter, the Group owner and the bots' owner.
    fn start(
        &self,
        n: u8,
        member: Id,
        conv: Id,
        channel: Id,
        with: &[Id],
        bots: &[Id],
    ) -> spaces_store::Result<u64> {
        self.start_by(n, member, conv, channel, with, bots, &mut Keeper)
    }
    /// [`Self::start`], released by `releaser`.
    #[allow(clippy::too_many_arguments)]
    fn start_by(
        &self,
        n: u8,
        member: Id,
        conv: Id,
        channel: Id,
        with: &[Id],
        bots: &[Id],
        releaser: &mut dyn Releaser,
    ) -> spaces_store::Result<u64> {
        let mut readers = with.to_vec();
        readers.extend([member, self.owner]);
        if !bots.is_empty() {
            readers.push(self.jo);
        }
        let readers = sorted(readers);
        // Sealed to the readers' enrolled devices, as a client does; none
        // when the request for them is refused (the start is then too).
        let devices = self.seal_keys(n, spaces_store::PrivatePlace::Channel(channel), &readers);
        let key = EpochKey {
            readers,
            bots: bots.to_vec(),
            devices,
            record: vec![1; 8],
            abilities: None,
        };
        self.person(n).private_start(
            conv,
            channel,
            Some([1; 16]),
            with,
            &self.reply(n, member, conv, conv[0]),
            &key,
            Some(releaser),
        )
    }
    /// The enrolled seal keys of `whose` at `place`, as `n` is given them.
    fn seal_keys(&self, n: u8, place: spaces_store::PrivatePlace, whose: &[Id]) -> Vec<Vec<u8>> {
        self.person(n)
            .private_devices(place, whose)
            .map(|d| d.into_iter().map(|d| d.seal_key).collect())
            .unwrap_or_default()
    }
    /// A record for exactly the current readers, bots and devices of `conv`.
    fn sealed_now(&self, conv: Id, channel: Id, tag: u8) -> EpochKey {
        let rows = self
            .person(MINA)
            .private_list(channel, Some(&mut Cleared))
            .unwrap();
        let row = rows.iter().find(|r| r.id == conv).unwrap();
        EpochKey {
            readers: row.readers.clone(),
            bots: row.bots.clone(),
            devices: self.seal_keys(
                MINA,
                spaces_store::PrivatePlace::Conversation(conv),
                &row.readers,
            ),
            record: vec![tag; 8],
            abilities: None,
        }
    }
    fn epoch(&self, conv: Id) -> u64 {
        self.person(MINA)
            .private_open(conv, 0, Some(&mut Cleared))
            .unwrap()
            .epoch
    }
    fn seqs(&self, n: u8, conv: Id) -> Vec<(u64, u64)> {
        self.person(n)
            .private_open(conv, 0, Some(&mut Cleared))
            .unwrap()
            .entries
            .iter()
            .map(|e| (e.seq, e.epoch))
            .collect()
    }
    fn key_epochs(&self, n: u8, conv: Id) -> Vec<u64> {
        self.person(n)
            .private_open(conv, 0, Some(&mut Cleared))
            .unwrap()
            .keys
            .iter()
            .map(|k| k.epoch)
            .collect()
    }
}

#[test]
fn a_send_under_an_old_epoch_or_without_a_key_record_is_refused_and_not_stored() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [50; 16];
    assert_eq!(a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap(), 1);
    let late = a.reply(JO, a.jo, conv, 2);
    assert_eq!(
        a.person(JO)
            .private_send(conv, 1, &late, Some(&mut Keeper))
            .unwrap(),
        2
    );

    // Kim joins: epoch 2, which has no record yet.
    a.person(JO).private_add(conv, a.kim).unwrap();
    assert_eq!(a.epoch(conv), 2);
    let stale = a.reply(JO, a.jo, conv, 3);
    assert!(readers_changed(a.person(JO).private_send(
        conv,
        1,
        &stale,
        Some(&mut Keeper)
    )));
    assert!(readers_changed(a.person(JO).private_send(
        conv,
        2,
        &stale,
        Some(&mut Keeper)
    )));
    assert!(readers_changed(a.person(JO).private_send(
        conv,
        3,
        &stale,
        Some(&mut Keeper)
    )));
    assert_eq!(a.seqs(MINA, conv), vec![(1, 1), (2, 1)]);
    assert_eq!(
        a.person(MINA)
            .private_list(a.general, Some(&mut Cleared))
            .unwrap()[0]
            .count,
        2
    );

    // Once re-sealed, the same message goes through under the new epoch:
    // nothing of the refused sends was kept.
    a.person(JO)
        .private_rekey(conv, 2, &a.sealed_now(conv, a.general, 2))
        .unwrap();
    assert_eq!(
        a.person(JO)
            .private_send(conv, 2, &stale, Some(&mut Keeper))
            .unwrap(),
        3
    );
    // A retry is the same reply; the same message under another epoch is not.
    assert_eq!(
        a.person(JO)
            .private_send(conv, 2, &stale, Some(&mut Keeper))
            .unwrap(),
        3
    );
    assert!(matches!(
        a.person(JO)
            .private_send(conv, 1, &stale, Some(&mut Keeper)),
        Err(StoreError::Policy(Conflict))
    ));
    // A retry of a reply stored before the change still answers with it.
    assert_eq!(
        a.person(JO)
            .private_send(conv, 1, &late, Some(&mut Keeper))
            .unwrap(),
        2
    );
    assert_eq!(a.seqs(MINA, conv), vec![(1, 1), (2, 1), (3, 2)]);
}

#[test]
fn adding_or_removing_a_reader_advances_the_epoch_once() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [51; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    assert_eq!(a.epoch(conv), 1);
    a.person(JO).private_add(conv, a.kim).unwrap();
    assert_eq!(a.epoch(conv), 2);
    // Adding a reader again changes nothing.
    a.person(JO).private_add(conv, a.kim).unwrap();
    assert_eq!(a.epoch(conv), 2);

    // Only the starter or the Group owner removes; never the Group owner.
    assert!(denied(a.person(KIM).private_remove(conv, a.jo)));
    assert!(denied(a.person(JO).private_remove(conv, a.owner)));
    assert_eq!(a.epoch(conv), 2);
    a.person(JO).private_remove(conv, a.kim).unwrap();
    assert_eq!(a.epoch(conv), 3);
    // Removing someone who isn't a reader changes nothing.
    a.person(JO).private_remove(conv, a.kim).unwrap();
    assert_eq!(a.epoch(conv), 3);
    a.person(MINA).private_add(conv, a.kim).unwrap();
    a.person(MINA).private_remove(conv, a.kim).unwrap();
    assert_eq!(a.epoch(conv), 5);

    // Leaving the Group takes a reader out and advances the epoch too.
    a.person(MINA).private_add(conv, a.kim).unwrap();
    assert_eq!(a.epoch(conv), 6);
    a.apply(MINA, 41, RemoveMember(a.kim));
    assert_eq!(a.epoch(conv), 7);
    let row = &a
        .person(MINA)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()[0];
    assert_eq!(row.readers, sorted(vec![a.jo, a.owner]));
}

#[test]
fn a_key_record_is_stored_once_by_a_reader_and_only_for_the_current_readers() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [52; 16];
    // The first record must name every reader, the Group owner included.
    let first = a.reply(JO, a.jo, conv, 2);
    let without_owner = EpochKey {
        readers: vec![a.jo],
        bots: vec![],
        devices: Vec::new(),
        record: vec![1; 8],
        abilities: None,
    };
    assert!(denied(a.person(JO).private_start(
        conv,
        a.general,
        Some([1; 16]),
        &[],
        &first,
        &without_owner,
        Some(&mut Keeper)
    )));
    assert!(a
        .person(JO)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()
        .is_empty());
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();

    // Not a reader: no record.
    assert!(denied(a.person(KIM).private_rekey(
        conv,
        1,
        &a.sealed_now(conv, a.general, 9)
    )));
    let before = a.sealed_now(conv, a.general, 2);
    a.person(JO).private_add(conv, a.kim).unwrap();
    // An old epoch, or a record that leaves someone out or adds a bot, is refused.
    assert!(readers_changed(a.person(JO).private_rekey(
        conv,
        1,
        &a.sealed_now(conv, a.general, 2)
    )));
    assert!(denied(a.person(JO).private_rekey(conv, 2, &before)));
    let with_bot = EpochKey {
        bots: vec![a.build],
        ..a.sealed_now(conv, a.general, 2)
    };
    assert!(denied(a.person(JO).private_rekey(conv, 2, &with_bot)));
    // The new reader may seal it; once only, though a retry is the same.
    let now = a.sealed_now(conv, a.general, 2);
    a.person(KIM).private_rekey(conv, 2, &now).unwrap();
    a.person(JO).private_rekey(conv, 2, &now).unwrap();
    assert!(matches!(
        a.person(JO)
            .private_rekey(conv, 2, &a.sealed_now(conv, a.general, 3)),
        Err(StoreError::Policy(Conflict))
    ));
    // Jo uses both records; Kim, who reads from epoch 2, only the new one.
    let records = a
        .person(JO)
        .private_open(conv, 0, Some(&mut Cleared))
        .unwrap()
        .keys;
    assert_eq!(
        records
            .iter()
            .map(|k| (k.epoch, k.record.clone()))
            .collect::<Vec<_>>(),
        vec![(1, vec![1; 8]), (2, vec![2; 8])]
    );
    assert_eq!(a.key_epochs(KIM, conv), vec![2]);
}

#[test]
fn a_removed_reader_gets_nothing_further_also_of_older_replies() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [53; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    a.person(JO).private_add(conv, a.kim).unwrap();
    a.person(JO)
        .private_rekey(conv, 2, &a.sealed_now(conv, a.general, 2))
        .unwrap();
    a.person(JO)
        .private_send(conv, 2, &a.reply(JO, a.jo, conv, 2), Some(&mut Keeper))
        .unwrap();
    assert_eq!(a.seqs(KIM, conv), vec![(2, 2)]);

    a.person(JO).private_remove(conv, a.kim).unwrap();
    assert!(denied(a.person(KIM).private_open(
        conv,
        0,
        Some(&mut Cleared)
    )));
    assert!(denied(a.person(KIM).private_open(
        conv,
        1,
        Some(&mut Cleared)
    )));
    assert!(a
        .person(KIM)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()
        .is_empty());
    // Refused as not a reader, before any epoch is looked at.
    assert!(denied(a.person(KIM).private_send(
        conv,
        1,
        &a.reply(KIM, a.kim, conv, 3),
        Some(&mut Keeper)
    )));
    assert!(denied(a.person(KIM).private_rekey(
        conv,
        3,
        &a.sealed_now(conv, a.general, 3)
    )));
    a.person(JO)
        .private_rekey(conv, 3, &a.sealed_now(conv, a.general, 3))
        .unwrap();
    a.person(JO)
        .private_send(conv, 3, &a.reply(JO, a.jo, conv, 4), Some(&mut Keeper))
        .unwrap();

    // Added again, Kim reads only from then on: no reply and no record from
    // before, even those once sealed for Kim.
    a.person(JO).private_add(conv, a.kim).unwrap();
    a.person(JO)
        .private_rekey(conv, 4, &a.sealed_now(conv, a.general, 4))
        .unwrap();
    assert!(a.seqs(KIM, conv).is_empty());
    assert_eq!(a.key_epochs(KIM, conv), vec![4]);
    let row = &a
        .person(KIM)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()[0];
    assert_eq!((row.count, row.reads_from), (0, 4));
}

#[test]
fn counts_and_repliers_are_exact_for_each_reader_including_one_added_later() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [54; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    // Jo and Mina, the Group owner, read it; Kim sees nothing of it.
    let jo = a
        .person(JO)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap();
    assert_eq!(
        (jo[0].count, jo[0].repliers.clone(), jo[0].readers.clone()),
        (1, vec![Replier::Member(a.jo)], sorted(vec![a.jo, a.owner]))
    );
    assert!(a
        .person(KIM)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()
        .is_empty());
    assert!(denied(a.person(KIM).private_open(
        conv,
        0,
        Some(&mut Cleared)
    )));
    // Replies count once each; repliers are distinct, in first-reply order.
    a.person(MINA)
        .private_send(conv, 1, &a.reply(MINA, a.owner, conv, 2), Some(&mut Keeper))
        .unwrap();
    a.person(JO)
        .private_send(conv, 1, &a.reply(JO, a.jo, conv, 3), Some(&mut Keeper))
        .unwrap();
    let jo = a
        .person(JO)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap();
    assert_eq!(
        (jo[0].count, jo[0].repliers.clone()),
        (3, vec![Replier::Member(a.jo), Replier::Member(a.owner)])
    );

    // Kim, added later, reads from then on: no earlier reply or author.
    a.person(JO).private_add(conv, a.kim).unwrap();
    let k = a
        .person(KIM)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap();
    assert_eq!(
        (k[0].count, k[0].repliers.clone(), k[0].reads_from),
        (0, vec![], 4)
    );
    a.person(KIM)
        .private_rekey(conv, 2, &a.sealed_now(conv, a.general, 2))
        .unwrap();
    a.person(JO)
        .private_send(conv, 2, &a.reply(JO, a.jo, conv, 4), Some(&mut Keeper))
        .unwrap();
    a.person(KIM)
        .private_send(conv, 2, &a.reply(KIM, a.kim, conv, 5), Some(&mut Keeper))
        .unwrap();
    let k = a
        .person(KIM)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap();
    assert_eq!(
        (k[0].count, k[0].repliers.clone()),
        (2, vec![Replier::Member(a.jo), Replier::Member(a.kim)])
    );
    assert_eq!(a.seqs(KIM, conv), vec![(4, 2), (5, 2)]);
    // Everyone else's view is unchanged by Kim's narrower one.
    let m = a
        .person(MINA)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap();
    assert_eq!(
        (m[0].count, m[0].repliers.clone()),
        (
            5,
            vec![
                Replier::Member(a.jo),
                Replier::Member(a.owner),
                Replier::Member(a.kim)
            ]
        )
    );
}

#[test]
fn a_bot_replies_as_itself_under_the_current_epoch_and_leaves_with_its_removal() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [55; 16];
    // Kim starts it with Build, Jo's bot: Jo reads it as Build's owner.
    a.start(KIM, a.kim, conv, a.general, &[], &[a.build])
        .unwrap();
    let row = &a
        .person(JO)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()[0];
    assert_eq!(
        (row.readers.clone(), row.bots.clone()),
        (sorted(vec![a.kim, a.jo, a.owner]), vec![a.build])
    );
    // Build's owner can't be removed while Build is in it.
    assert!(denied(a.person(KIM).private_remove(conv, a.jo)));
    // Build reads with the record sealed for it. Its own private reply
    // names no asker whose right is confirmed at the gate's head, so it is
    // cannot_check and nothing is stored (D5); only an approval
    // publication gets a bot's words in.
    let build = a.bot(BUILD);
    let opened = build.private_open(conv, 0, Some(&mut Cleared)).unwrap();
    assert_eq!(
        (opened.epoch, opened.keys.len(), opened.entries.len()),
        (1, 1, 1)
    );
    assert!(matches!(
        build.private_send(conv, 1, &a.reply(BUILD, a.jo, conv, 2), Some(&mut Keeper)),
        Err(StoreError::Unconfirmed)
    ));
    a.person(JO)
        .private_send(conv, 1, &a.reply(JO, a.jo, conv, 3), Some(&mut Keeper))
        .unwrap();
    let row = &a
        .person(KIM)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()[0];
    assert_eq!(row.count, 2);
    assert_eq!(
        row.repliers,
        vec![Replier::Member(a.kim), Replier::Member(a.jo)]
    );
    // Notes, not in it, reads and writes nothing there.
    let notes = a.bot(NOTES);
    assert!(denied(notes.private_open(conv, 0, Some(&mut Cleared))));
    assert!(denied(notes.private_send(
        conv,
        1,
        &a.reply(NOTES, a.jo, conv, 4),
        Some(&mut Keeper)
    )));
    // Once Build is removed, it is out and the epoch has moved on.
    a.apply(JO, 42, RemoveBot(a.build));
    let row = &a
        .person(KIM)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()[0];
    assert!(row.bots.is_empty());
    assert_eq!(a.epoch(conv), 2);
    assert!(readers_changed(a.person(KIM).private_send(
        conv,
        1,
        &a.reply(KIM, a.kim, conv, 5),
        Some(&mut Keeper)
    )));
}

#[test]
fn a_member_who_leaves_takes_their_bots_out_of_private_conversations() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [56; 16];
    a.start(KIM, a.kim, conv, a.general, &[], &[a.build])
        .unwrap();
    a.apply(MINA, 43, RemoveMember(a.jo));
    let row = &a
        .person(KIM)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()[0];
    assert_eq!(
        (row.readers.clone(), row.bots.clone()),
        (sorted(vec![a.kim, a.owner]), vec![])
    );
    assert_eq!(a.epoch(conv), 2);
}

#[test]
fn only_people_who_read_the_channel_and_a_real_parent_make_a_private_conversation() {
    let a = atlas();
    a.parent(a.design, 1);
    let conv = [57; 16];
    // Kim isn't in Design; the parent must be a message in that channel.
    assert!(denied(a.start(JO, a.jo, conv, a.design, &[a.kim], &[])));
    assert!(denied(a.start(KIM, a.kim, conv, a.design, &[], &[])));
    let key = EpochKey {
        readers: sorted(vec![a.jo, a.owner]),
        bots: vec![],
        devices: Vec::new(),
        record: vec![1; 8],
        abilities: None,
    };
    let first = a.reply(JO, a.jo, conv, conv[0]);
    assert!(denied(a.person(JO).private_start(
        conv,
        a.design,
        Some([9; 16]),
        &[],
        &first,
        &key,
        Some(&mut Keeper)
    )));
    // A retry of the same start is the same reply; a changed one conflicts.
    assert_eq!(a.start(JO, a.jo, conv, a.design, &[], &[]).unwrap(), 1);
    assert_eq!(a.start(JO, a.jo, conv, a.design, &[], &[]).unwrap(), 1);
    let other = EpochKey {
        devices: Vec::new(),
        record: vec![7; 8],
        ..key.clone()
    };
    assert!(matches!(
        a.person(JO).private_start(
            conv,
            a.design,
            Some([1; 16]),
            &[],
            &first,
            &other,
            Some(&mut Keeper)
        ),
        Err(StoreError::Policy(Conflict))
    ));
    a.parent(a.design, 3);
    assert!(matches!(
        a.person(JO).private_start(
            conv,
            a.design,
            Some([3; 16]),
            &[],
            &first,
            &key,
            Some(&mut Keeper)
        ),
        Err(StoreError::Policy(Conflict))
    ));
    // A reply signed for another conversation is refused here.
    assert!(denied(a.person(JO).private_send(
        conv,
        1,
        &a.reply(JO, a.jo, [58; 16], 4),
        Some(&mut Keeper)
    )));
}

const DAY: u64 = 86_400_000;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[test]
fn replies_at_or_below_the_retention_floor_never_count_and_are_never_returned() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [59; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    let now = now();
    let second = a.reply(JO, a.jo, conv, 2);
    a.person(JO)
        .private_send_at(conv, 1, &second, Some(&mut Keeper), now)
        .unwrap();
    a.apply(MINA, 44, SetRetention { days: 1, now });
    let row = |n: u8, at: u64| {
        a.person(n)
            .private_list_at(a.general, Some(&mut Cleared), at)
            .unwrap()[0]
            .clone()
    };
    let r = row(JO, now);
    assert_eq!((r.head, r.floor, r.count), (2, 0, 2));

    // Two days on, both replies are past retention: hidden before any purge.
    let later = now + 2 * DAY;
    let r = row(JO, later);
    assert_eq!(
        (r.head, r.floor, r.excluded_through, r.count, r.unread),
        (2, 2, 2, 0, 0)
    );
    assert!(r.repliers.is_empty());
    assert!(a
        .person(JO)
        .private_open_at(conv, 0, Some(&mut Cleared), later)
        .unwrap()
        .entries
        .is_empty());

    // The next reply purges them; their sequences are never reused.
    let third = a.reply(MINA, a.owner, conv, 3);
    assert_eq!(
        a.person(MINA)
            .private_send_at(conv, 1, &third, Some(&mut Keeper), later)
            .unwrap(),
        3
    );
    let r = row(JO, later);
    assert_eq!(
        (r.head, r.floor, r.count, r.repliers),
        (3, 2, 1, vec![Replier::Member(a.owner)])
    );
    for after in [0, 1, 2] {
        let open = a
            .person(JO)
            .private_open_at(conv, after, Some(&mut Cleared), later)
            .unwrap();
        assert_eq!(
            open.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![3]
        );
    }
    // A retry of a purged reply answers with its sequence and stores nothing;
    // another message under its ID conflicts.
    assert_eq!(
        a.person(JO)
            .private_send_at(conv, 1, &second, Some(&mut Keeper), later)
            .unwrap(),
        2
    );
    let forged = Message {
        group: a.group,
        channel: conv,
        id: [2; 16],
        member: a.jo,
        author: key(JO).public_key(),
        created: 2,
        text: "other".into(),
    }
    .signed(&key(JO))
    .unwrap();
    assert!(matches!(
        a.person(JO)
            .private_send_at(conv, 1, &forged, Some(&mut Keeper), later),
        Err(StoreError::Policy(Conflict))
    ));
    assert_eq!(row(JO, later).head, 3);

    // Someone added now reads from after the head, with the same floor.
    a.person(JO).private_add(conv, a.kim).unwrap();
    let r = row(KIM, later);
    assert_eq!(
        (r.head, r.floor, r.count, r.reads_from, r.excluded_through),
        (3, 2, 0, 4, 3)
    );
}

#[test]
fn a_conversation_started_from_the_message_box_has_no_parent_message() {
    let a = atlas();
    let conv = [60; 16];
    let first = a.reply(JO, a.jo, conv, conv[0]);
    let key = EpochKey {
        readers: sorted(vec![a.jo, a.owner]),
        bots: vec![],
        devices: Vec::new(),
        record: vec![1; 8],
        abilities: None,
    };
    let start = |under| {
        a.person(JO)
            .private_start(conv, a.general, under, &[], &first, &key, Some(&mut Keeper))
    };
    assert_eq!(start(None).unwrap(), 1);
    assert_eq!(start(None).unwrap(), 1);
    let row = &a
        .person(MINA)
        .private_list(a.general, Some(&mut Cleared))
        .unwrap()[0];
    assert_eq!((row.under, row.count), (None, 1));
    // A retry naming a parent is another start.
    a.parent(a.general, 1);
    assert!(matches!(
        start(Some([1; 16])),
        Err(StoreError::Policy(Conflict))
    ));
}

#[test]
fn unread_counts_others_visible_replies_past_each_readers_position_and_floor() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [61; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    for id in [2, 3] {
        a.person(MINA)
            .private_send(
                conv,
                1,
                &a.reply(MINA, a.owner, conv, id),
                Some(&mut Keeper),
            )
            .unwrap();
    }
    let row = |n: u8| {
        a.person(n)
            .private_list(a.general, Some(&mut Cleared))
            .unwrap()[0]
            .clone()
    };
    // Nothing is read yet: every visible reply someone else wrote is unread.
    // Jo started it (1), Mina answered twice (2, 3): their own never count.
    let (jo, mina) = (row(JO), row(MINA));
    assert_eq!(
        (jo.last, jo.unread, jo.excluded_through, jo.audience_version),
        (Some([3; 16]), 2, 0, 1)
    );
    assert_eq!(mina.unread, 1);

    // The position only moves forward and never past the head.
    assert_eq!(a.person(JO).private_mark_read(conv, 2).unwrap(), 2);
    assert_eq!(row(JO).unread, 1);
    assert_eq!(a.person(JO).private_mark_read(conv, 1).unwrap(), 2);
    assert_eq!(a.person(JO).private_mark_read(conv, 99).unwrap(), 3);
    assert_eq!(row(JO).unread, 0);
    assert_eq!(row(MINA).unread, 1);
    assert!(denied(a.person(KIM).private_mark_read(conv, 1)));

    // Kim, added later, has nothing to read yet, then just the new reply.
    a.person(JO).private_add(conv, a.kim).unwrap();
    let kim = row(KIM);
    assert_eq!(
        (
            kim.last,
            kim.unread,
            kim.excluded_through,
            kim.audience_version
        ),
        (None, 0, 3, 2)
    );
    a.person(JO)
        .private_rekey(conv, 2, &a.sealed_now(conv, a.general, 2))
        .unwrap();
    a.person(JO)
        .private_send(conv, 2, &a.reply(JO, a.jo, conv, 4), Some(&mut Keeper))
        .unwrap();
    let kim = row(KIM);
    assert_eq!((kim.last, kim.unread), (Some([4; 16]), 1));
    // Jo's own new reply is not unread for Jo.
    assert_eq!(row(JO).unread, 0);
    assert_eq!(a.person(KIM).private_mark_read(conv, 4).unwrap(), 4);
    assert_eq!(row(KIM).unread, 0);
}

#[test]
fn devices_are_given_only_for_those_who_may_read_and_have_enrolled() {
    use spaces_store::{
        PrivatePlace::{Channel, Conversation},
        SealDevice,
    };
    let a = atlas();
    let devices = |n: u8, place, whose: &[Id]| a.person(n).private_devices(place, whose);
    let enroll = |n: u8, tag: u8| a.person(n).private_enroll(&[tag; 65], &[tag; 8]);
    let device = |member: Id, n: u8, tag: u8| SealDevice {
        member,
        device: key(n).public_key(),
        seal_key: vec![tag; 65],
        proof: vec![tag; 8],
        abilities: None,
    };
    // Nobody has enrolled: nothing to seal to, though the request is allowed.
    assert!(devices(MINA, Channel(a.design), &[a.jo])
        .unwrap()
        .is_empty());
    enroll(JO, 1).unwrap();
    // Enrolling again replaces the device's earlier seal key.
    enroll(JO, 2).unwrap();
    // A new conversation in Design: Jo and Build (Jo's device), not Kim.
    assert_eq!(
        devices(MINA, Channel(a.design), &[a.jo, a.build]).unwrap(),
        vec![device(a.jo, JO, 2)]
    );
    assert!(denied(devices(MINA, Channel(a.design), &[a.kim])));
    assert!(denied(devices(KIM, Channel(a.design), &[a.jo])));

    // An existing conversation: only its readers, asked by a reader.
    a.parent(a.general, 1);
    let conv = [62; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    enroll(MINA, 3).unwrap();
    enroll(KIM, 4).unwrap();
    let mut expected = vec![device(a.owner, MINA, 3), device(a.jo, JO, 2)];
    expected.sort_by_key(|d| d.member);
    assert_eq!(
        devices(JO, Conversation(conv), &[a.owner, a.jo]).unwrap(),
        expected
    );
    assert!(denied(devices(JO, Conversation(conv), &[a.kim])));
    assert!(denied(devices(KIM, Conversation(conv), &[a.jo])));
    a.person(JO).private_add(conv, a.kim).unwrap();
    assert_eq!(
        devices(JO, Conversation(conv), &[a.kim]).unwrap(),
        vec![device(a.kim, KIM, 4)]
    );

    // A revoked device is never sealed to again.
    let jo_device = a
        .person(JO)
        .devices(1, None, false)
        .unwrap()
        .devices
        .iter()
        .find(|d| d.current)
        .unwrap()
        .id;
    a.apply(MINA, 45, RevokeDevice(jo_device));
    assert!(devices(MINA, Conversation(conv), &[a.jo])
        .unwrap()
        .is_empty());
}

#[test]
fn a_key_record_is_sealed_to_exactly_the_readers_enrolled_unrevoked_devices() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [63; 16];
    // Nobody enrolled yet: the first record is sealed to nobody, and that is exact.
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    let enroll = |n: u8, tag: u8| a.person(n).private_enroll(&[tag; 65], &[tag; 8]).unwrap();
    enroll(JO, 2);
    enroll(MINA, 3);
    enroll(KIM, 4);
    // Kim joins: read by Jo, Kim and Mina (the Group owner). Each enrollment
    // and the join moved the conversation to a new epoch; use the current one.
    a.person(JO).private_add(conv, a.kim).unwrap();
    let to = |tags: &[u8]| EpochKey {
        devices: tags.iter().map(|t| vec![*t; 65]).collect(),
        ..a.sealed_now(conv, a.general, 2)
    };
    let changed = |key: EpochKey| {
        matches!(
            a.person(JO).private_rekey(conv, a.epoch(conv), &key),
            Err(StoreError::ReadersChanged)
        )
    };
    assert!(changed(to(&[2, 3])), "Kim's device is missing");
    assert!(changed(to(&[2, 3, 4, 9])), "an extra device");
    assert!(changed(to(&[2, 3, 3, 4])), "a device twice");
    // A bot that does not read the conversation is refused outright.
    let with_bot = EpochKey {
        bots: vec![a.build],
        ..to(&[2, 3, 4])
    };
    assert!(denied(a.person(JO).private_rekey(
        conv,
        a.epoch(conv),
        &with_bot
    )));

    // Kim's device is revoked: sealing to it is refused, leaving it out is exact.
    let kim_device = a
        .person(KIM)
        .devices(1, None, false)
        .unwrap()
        .devices
        .iter()
        .find(|d| d.current)
        .unwrap()
        .id;
    let before = a.epoch(conv);
    a.apply(MINA, 46, RevokeDevice(kim_device));
    assert_eq!(
        a.epoch(conv),
        before + 1,
        "the revocation starts a new epoch"
    );
    assert!(changed(to(&[2, 3, 4])), "a revoked device");
    let now = a.epoch(conv);
    a.person(JO).private_rekey(conv, now, &to(&[2, 3])).unwrap();
    // The same record again is the same store.
    a.person(JO).private_rekey(conv, now, &to(&[2, 3])).unwrap();
}

const PHONE: u8 = 20;
const TABLET: u8 = 21;

impl Atlas {
    /// A further device for Jo, approved from Jo's first device.
    fn jo_device(&self, n: u8) -> Id {
        let request = self
            .store
            .request_device(
                &proof(self.group, &key(n), Login::AddDevice { member: self.jo }),
                10,
            )
            .unwrap();
        let rev = self.person(MINA).view().unwrap().revision;
        self.person(JO)
            .apply(
                [n; 16],
                rev,
                ApproveDevice {
                    id: request.id,
                    applicant: key(n).public_key(),
                    now: 10,
                },
            )
            .unwrap()
            .id
    }
    /// What a client does on `readers_changed`: seal the current epoch to
    /// the live devices, then send again.
    fn rekey_and_send(&self, conv: Id, tag: u8, id: u8) -> u64 {
        let epoch = self.epoch(conv);
        self.person(JO)
            .private_rekey(conv, epoch, &self.sealed_now(conv, self.general, tag))
            .unwrap();
        self.person(JO)
            .private_send(
                conv,
                epoch,
                &self.reply(JO, self.jo, conv, id),
                Some(&mut Keeper),
            )
            .unwrap();
        epoch
    }
}

#[test]
fn revoking_a_device_starts_a_new_epoch_that_never_reaches_it() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [64; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    let phone = a.jo_device(PHONE);
    let enroll = |k: u8, tag: u8| {
        a.store
            .session(a.group, &key(k))
            .unwrap()
            .private_enroll(&[tag; 65], &[tag; 8])
            .unwrap()
    };
    enroll(JO, 2);
    enroll(PHONE, 7);
    enroll(MINA, 3);
    let before = a.rekey_and_send(conv, 1, 10);
    let to = |tags: &[u8]| EpochKey {
        devices: tags.iter().map(|t| vec![*t; 65]).collect(),
        ..a.sealed_now(conv, a.general, 9)
    };

    let row = || {
        a.person(JO)
            .private_list(a.general, Some(&mut Cleared))
            .unwrap()
            .into_iter()
            .find(|r| r.id == conv)
            .unwrap()
    };
    let audience = row().audience_version;
    // The phone is revoked while Jo is about to send under the old epoch.
    a.apply(JO, 40, RevokeDevice(phone));
    assert!(readers_changed(a.person(JO).private_send(
        conv,
        before,
        &a.reply(JO, a.jo, conv, 11),
        Some(&mut Keeper)
    )));
    let after = a.epoch(conv);
    assert_eq!(after, before + 1);
    // The readers are the same people: the audience version did not move,
    // so a client resends without asking the person again.
    assert_eq!(row().audience_version, audience);
    assert_eq!(row().epoch, after);
    // Nothing for the new epoch may be sealed to the phone; without it, it is exact.
    assert!(readers_changed(a.person(JO).private_rekey(
        conv,
        after,
        &to(&[2, 3, 7])
    )));
    assert_eq!(a.rekey_and_send(conv, 2, 11), after);
    let keys = a
        .person(JO)
        .private_open(conv, 0, Some(&mut Cleared))
        .unwrap()
        .keys;
    let epochs: Vec<u64> = keys.iter().map(|k| k.epoch).collect();
    // History stays readable: the earlier record is kept.
    assert!(epochs.contains(&before) && epochs.contains(&after));
    // The revoked phone cannot even ask any more.
    assert!(a.store.session(a.group, &key(PHONE)).is_err());
}

#[test]
fn enrolling_a_device_starts_a_new_epoch_sealed_to_it() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [65; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    let session = |k: u8| a.store.session(a.group, &key(k)).unwrap();
    session(JO).private_enroll(&[2; 65], &[2; 8]).unwrap();
    session(MINA).private_enroll(&[3; 65], &[3; 8]).unwrap();
    let before = a.rekey_and_send(conv, 1, 10);
    // The same seal key again changes nothing.
    session(JO).private_enroll(&[2; 65], &[2; 8]).unwrap();
    assert_eq!(a.epoch(conv), before);

    a.jo_device(TABLET);
    session(TABLET).private_enroll(&[8; 65], &[8; 8]).unwrap();
    let after = a.epoch(conv);
    assert_eq!(after, before + 1);
    assert!(readers_changed(session(JO).private_send(
        conv,
        before,
        &a.reply(JO, a.jo, conv, 11),
        Some(&mut Keeper)
    )));
    let missing = EpochKey {
        devices: vec![vec![2; 65], vec![3; 65]],
        ..a.sealed_now(conv, a.general, 9)
    };
    assert!(readers_changed(
        session(JO).private_rekey(conv, after, &missing)
    ));
    assert_eq!(a.rekey_and_send(conv, 2, 11), after);
    let sealed = a.sealed_now(conv, a.general, 2);
    assert!(
        sealed.devices.contains(&vec![8; 65]),
        "the next record includes the tablet"
    );
}

/// A device's abilities declaration is kept only for its own enrolled seal
/// key and only with a rising counter; connecting without a name withdraws
/// it until a newer declaration; a new seal key drops the declaration. The
/// first one raises the file's floor to S's.
#[test]
fn a_declaration_rises_is_withdrawn_and_comes_back_only_newer() {
    use spaces_store::{DeviceAbilities, PrivatePlace::Channel};
    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }
    let a = atlas();
    let jo = a.person(JO);
    let unbounded = names(&["sealed-unbounded-v1"]);
    let both = names(&["sealed-long-v1", "sealed-unbounded-v1"]);
    let declare = |counter: u64, abilities: &[String]| {
        jo.private_declare(&[2; 65], a.jo, &[counter as u8; 8], counter, abilities)
    };
    let listed = || {
        a.person(MINA)
            .private_devices(Channel(a.design), &[a.jo])
            .unwrap()
            .remove(0)
            .abilities
    };
    let version = || -> i64 {
        let path = a
            ._root
            .path()
            .join("spaces")
            .join(hex::encode(a.group))
            .join("space.sqlite");
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap()
    };
    let stale = |r: spaces_store::Result<()>| matches!(r, Err(StoreError::Policy(Stale)));
    let before = version();
    // Not enrolled yet, or for another seal key: refused.
    assert!(denied(declare(1, &unbounded)));
    jo.private_enroll(&[2; 65], &[2; 8]).unwrap();
    let other_seal = jo.private_declare(&[3; 65], a.jo, &[1; 8], 1, &unbounded);
    assert!(denied(other_seal));
    // A declaration naming another member, for this device's seal key.
    let other_member = jo.private_declare(&[2; 65], a.kim, &[1; 8], 1, &unbounded);
    assert!(denied(other_member));
    assert_eq!(version(), before);
    declare(1, &both).unwrap();
    // The first declaration raises the floor to 4.
    assert_eq!(version() / 16, 4);
    assert_eq!(
        listed(),
        Some(DeviceAbilities {
            declaration: vec![1; 8],
            effective: both.clone(),
        })
    );
    // The same counter again, or an older one: stale, nothing changes.
    assert!(stale(declare(1, &both)));
    assert!(stale(declare(0, &both)));
    // Connecting without `sealed-long-v1` withdraws it, once; the signed
    // declaration stays byte for byte.
    assert!(jo.private_withdraw(&unbounded).unwrap());
    assert!(!jo.private_withdraw(&unbounded).unwrap());
    assert!(!jo.private_withdraw(&both).unwrap());
    assert_eq!(
        listed(),
        Some(DeviceAbilities {
            declaration: vec![1; 8],
            effective: unbounded.clone(),
        })
    );
    // Replaying the first declaration can't bring it back; a newer one does.
    assert!(stale(declare(1, &both)));
    declare(2, &both).unwrap();
    assert_eq!(listed().unwrap().effective, both);
    // An empty declaration withdraws everything and is still kept.
    declare(3, &[]).unwrap();
    assert_eq!(listed().unwrap().effective, Vec::<String>::new());
    // A device that never declared anything changes nothing.
    assert!(!a.person(KIM).private_withdraw(&[]).unwrap());
    // A new seal key drops the declaration: it named the old one.
    jo.private_enroll(&[4; 65], &[4; 8]).unwrap();
    assert_eq!(listed(), None);
    assert!(denied(declare(4, &both)));
    let fresh = jo.private_declare(&[4; 65], a.jo, &[4; 8], 1, &both);
    assert!(fresh.is_ok());
    assert_eq!(listed().unwrap().effective, both);
}

/// An epoch whose content needs abilities takes its record only when every
/// device it is sealed to has them, keeps it beside the key record, and
/// refuses sends once a device withdraws one.
#[test]
fn a_capable_epoch_needs_every_sealed_device_and_rechecks_at_send() {
    use spaces_store::EpochMark;
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [70; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    let (jo, mina) = (a.person(JO), a.person(MINA));
    jo.private_enroll(&[2; 65], &[2; 8]).unwrap();
    mina.private_enroll(&[3; 65], &[3; 8]).unwrap();
    let need = vec!["sealed-unbounded-v1".to_string()];
    let mark = EpochMark {
        signed: vec![7; 8],
        required: need.clone(),
    };
    let capable = |tag: u8| EpochKey {
        abilities: Some(mark.clone()),
        ..a.sealed_now(conv, a.general, tag)
    };
    let epoch = a.epoch(conv);
    // Nobody declared it, then only Jo: no capable epoch.
    let early = jo.private_rekey(conv, epoch, &capable(4));
    assert!(readers_changed(early));
    let declared = jo.private_declare(&[2; 65], a.jo, &[1; 8], 1, &need);
    assert!(declared.is_ok());
    let half = jo.private_rekey(conv, epoch, &capable(4));
    assert!(readers_changed(half));
    let declared = mina.private_declare(&[3; 65], a.owner, &[1; 8], 1, &need);
    assert!(declared.is_ok());
    jo.private_rekey(conv, epoch, &capable(4)).unwrap();
    // The same record again is the same store; without its mark, a conflict.
    jo.private_rekey(conv, epoch, &capable(4)).unwrap();
    let plain = a.sealed_now(conv, a.general, 4);
    let conflict = jo.private_rekey(conv, epoch, &plain);
    assert!(matches!(conflict, Err(StoreError::Policy(Conflict))));
    // Readers get the abilities record with its key record.
    let keys = jo.private_open(conv, 0, Some(&mut Cleared)).unwrap().keys;
    let current = keys.iter().find(|k| k.epoch == epoch).unwrap();
    assert_eq!(current.abilities.as_deref(), Some(&[7u8; 8][..]));
    let send = |id: u8| {
        let reply = a.reply(JO, a.jo, conv, id);
        jo.private_send(conv, epoch, &reply, Some(&mut Keeper))
    };
    send(10).unwrap();
    // Mina's device connects without the ability: the epoch no longer
    // covers it, so the next send must seal again.
    assert!(mina.private_withdraw(&[]).unwrap());
    assert!(readers_changed(send(11)));
}

/// A device that loses an ability its conversation's current epoch needs
/// moves that epoch on at once; the device, sealed to the old epoch, gets
/// `update_required` for its page until it declares the ability again. The
/// next epoch's first record is stored once.
#[test]
fn a_downgrade_moves_the_epoch_and_asks_the_device_to_update() {
    use spaces_store::EpochMark;
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [71; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    let (jo, mina) = (a.person(JO), a.person(MINA));
    jo.private_enroll(&[2; 65], &[2; 8]).unwrap();
    mina.private_enroll(&[3; 65], &[3; 8]).unwrap();
    let both = vec![
        "sealed-long-v1".to_string(),
        "sealed-unbounded-v1".to_string(),
    ];
    let need = vec!["sealed-unbounded-v1".to_string()];
    let declared = jo.private_declare(&[2; 65], a.jo, &[1; 8], 1, &both);
    assert!(declared.is_ok());
    let declared = mina.private_declare(&[3; 65], a.owner, &[1; 8], 1, &both);
    assert!(declared.is_ok());
    let capable = EpochKey {
        abilities: Some(EpochMark {
            signed: vec![7; 8],
            required: need.clone(),
        }),
        ..a.sealed_now(conv, a.general, 4)
    };
    let jo_epoch = || jo.private_open(conv, 0, Some(&mut Cleared)).unwrap().epoch;
    let open = |s: &spaces_store::Session<'_>| s.private_open(conv, 0, Some(&mut Cleared));
    let epoch = jo_epoch();
    jo.private_rekey(conv, epoch, &capable).unwrap();
    let reply = a.reply(JO, a.jo, conv, 10);
    let sent = jo.private_send(conv, epoch, &reply, Some(&mut Keeper));
    assert!(sent.is_ok());
    // Dropping an ability the epoch doesn't need changes nothing.
    assert!(mina.private_withdraw(&need).unwrap());
    assert_eq!(jo_epoch(), epoch);
    assert!(open(&mina).is_ok());
    // Dropping one it needs moves the epoch at once. Mina's device, sealed
    // to the old one, must update to read its page; Jo still reads.
    assert!(mina.private_withdraw(&[]).unwrap());
    let next = jo_epoch();
    assert_eq!(next, epoch + 1);
    assert!(matches!(open(&mina), Err(StoreError::UpdateRequired)));
    assert!(open(&jo).is_ok());
    // The next epoch, sealed without abilities to every device: the first
    // record wins, a second for it conflicts, and sends go through.
    let legacy = a.sealed_now(conv, a.general, 5);
    jo.private_rekey(conv, next, &legacy).unwrap();
    let other = a.sealed_now(conv, a.general, 6);
    let late = jo.private_rekey(conv, next, &other);
    assert!(matches!(late, Err(StoreError::Policy(Conflict))));
    let reply = a.reply(JO, a.jo, conv, 11);
    let sent = jo.private_send(conv, next, &reply, Some(&mut Keeper));
    assert!(sent.is_ok());
    // A newer declaration lets Mina read the capable epoch's page again.
    let declared = mina.private_declare(&[3; 65], a.owner, &[2; 8], 2, &need);
    assert!(declared.is_ok());
    assert!(open(&mina).is_ok());
}

/// `private.advance` moves a sealed legacy epoch on only for a reader, only
/// once every device reads what the next send needs, and only once: a
/// second caller with the same epoch gets `id_conflict` and uses the new
/// one. An epoch with no record yet, or already capable, isn't moved. The
/// legacy epochs keep reading as before.
#[test]
fn an_advance_moves_a_legacy_epoch_on_once_and_only_when_every_device_reads() {
    use spaces_store::EpochMark;
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [72; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    let (jo, mina) = (a.person(JO), a.person(MINA));
    jo.private_enroll(&[2; 65], &[2; 8]).unwrap();
    mina.private_enroll(&[3; 65], &[3; 8]).unwrap();
    let need = vec!["sealed-unbounded-v1".to_string()];
    let conflict = |r: spaces_store::Result<u64>| matches!(r, Err(StoreError::Policy(Conflict)));
    let update = |r: spaces_store::Result<u64>| matches!(r, Err(StoreError::UpdateRequired));
    // A sealed legacy epoch with a reply in it.
    let epoch = a.rekey_and_send(conv, 4, 10);
    // Not a reader: refused, nothing moves.
    assert!(denied(a.person(KIM).private_advance(conv, epoch, &need)));
    // Mina's device hasn't declared it: update required, nothing moves.
    let declared = jo.private_declare(&[2; 65], a.jo, &[1; 8], 1, &need);
    assert!(declared.is_ok());
    assert!(update(jo.private_advance(conv, epoch, &need)));
    assert_eq!(a.epoch(conv), epoch);
    // Every device reads it: one new epoch.
    let declared = mina.private_declare(&[3; 65], a.owner, &[1; 8], 1, &need);
    assert!(declared.is_ok());
    let next = jo.private_advance(conv, epoch, &need).unwrap();
    assert_eq!(next, epoch + 1);
    // The other caller of the race names the old epoch: a conflict, and
    // the conversation is at the one new epoch.
    assert!(conflict(mina.private_advance(conv, epoch, &need)));
    assert_eq!(a.epoch(conv), next);
    // The new epoch has no record yet: seal it, don't move it.
    assert!(conflict(jo.private_advance(conv, next, &need)));
    // Readers see legacy key records only, and open as before.
    let keys = jo.private_open(conv, 0, Some(&mut Cleared)).unwrap().keys;
    assert!(keys.iter().all(|k| k.abilities.is_none()));
    // Sealed capable, it covers what was asked: nothing to move.
    let capable = EpochKey {
        abilities: Some(EpochMark {
            signed: vec![7; 8],
            required: need.clone(),
        }),
        ..a.sealed_now(conv, a.general, 5)
    };
    jo.private_rekey(conv, next, &capable).unwrap();
    assert!(conflict(jo.private_advance(conv, next, &need)));
    assert_eq!(a.epoch(conv), next);
    // Between the advance and the send, a device loses the ability: the
    // send is refused, nothing is stored, and the epoch has moved on again.
    let before = a.seqs(JO, conv).len();
    assert!(mina.private_withdraw(&[]).unwrap());
    let reply = a.reply(JO, a.jo, conv, 20);
    let refused = jo.private_send(conv, next, &reply, Some(&mut Keeper));
    assert!(readers_changed(refused));
    assert_eq!(a.seqs(JO, conv).len(), before);
    let moved = jo.private_open(conv, 0, Some(&mut Cleared)).unwrap().epoch;
    assert_eq!(moved, next + 1);
}

/// Where a conversation stands is seen by its current readers only: the
/// live `private` event tells no one else that it exists.
#[test]
fn only_a_conversations_current_readers_see_where_it_stands() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [67; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    let marks = |n: u8| a.person(n).private_marks().unwrap();
    let jo = marks(JO);
    assert_eq!(jo.len(), 1);
    assert_eq!((jo[0].conversation, jo[0].channel), (conv, a.general));
    assert!(jo[0].head >= 1);
    assert_eq!(marks(MINA).len(), 1, "the owner reads it");
    assert!(marks(KIM).is_empty(), "outside it");
    // Added, Kim sees it and everyone's epoch moves; removed, Kim sees
    // nothing of it again.
    a.person(JO).private_add(conv, a.kim).unwrap();
    assert_eq!(marks(KIM).len(), 1);
    assert!(marks(JO)[0].epoch > jo[0].epoch);
    a.person(JO).private_remove(conv, a.kim).unwrap();
    assert!(marks(KIM).is_empty(), "removed");
    assert_eq!(marks(JO).len(), 1);
}

/// A device added to a member (the phone a desktop's link adds) joins in a
/// new epoch with its own seal key. No earlier epoch is sealed to it again.
#[test]
fn an_added_device_gets_no_earlier_epoch_sealed_to_it() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [66; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    let session = |k: u8| a.store.session(a.group, &key(k)).unwrap();
    session(JO).private_enroll(&[2; 65], &[2; 8]).unwrap();
    session(MINA).private_enroll(&[3; 65], &[3; 8]).unwrap();
    let before = a.rekey_and_send(conv, 1, 10);

    a.jo_device(TABLET);
    session(TABLET).private_enroll(&[8; 65], &[8; 8]).unwrap();
    // The earlier epoch's record cannot be replaced by one sealed to it too.
    let resealed = EpochKey {
        devices: vec![vec![2; 65], vec![3; 65], vec![8; 65]],
        ..a.sealed_now(conv, a.general, 9)
    };
    assert!(readers_changed(
        session(JO).private_rekey(conv, before, &resealed)
    ));
    // What it may fetch of that epoch is the record sealed before it came.
    let keys = session(TABLET)
        .private_open(conv, 0, Some(&mut Cleared))
        .unwrap()
        .keys;
    assert!(keys
        .iter()
        .filter(|k| k.epoch == before)
        .all(|k| k.record == vec![1; 8]));
    // It reads from a new epoch on, sealed to its own seal key.
    let after = a.rekey_and_send(conv, 2, 11);
    assert_eq!(after, before + 1);
    assert!(a
        .sealed_now(conv, a.general, 2)
        .devices
        .contains(&vec![8; 65]));
}

#[test]
fn a_reply_is_found_only_by_someone_who_reads_it_from_where_they_read() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [57; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    // The first reply carries the conversation's ID as its message ID.
    let first = conv;
    assert_eq!(a.person(JO).private_find(first).unwrap(), Some((conv, 1)));
    // An unknown ID and a reply Kim does not read answer the same.
    assert_eq!(a.person(KIM).private_find(first).unwrap(), None);
    assert_eq!(a.person(KIM).private_find([99; 16]).unwrap(), None);
    // Added later, Kim still does not find what came before.
    a.person(JO).private_add(conv, a.kim).unwrap();
    a.person(JO)
        .private_rekey(conv, 2, &a.sealed_now(conv, a.general, 2))
        .unwrap();
    assert_eq!(a.person(KIM).private_find(first).unwrap(), None);
    a.person(JO)
        .private_send(conv, 2, &a.reply(JO, a.jo, conv, 2), Some(&mut Keeper))
        .unwrap();
    assert_eq!(
        a.person(KIM).private_find([2; 16]).unwrap(),
        Some((conv, 2))
    );
    // Removed, Kim finds nothing of it again.
    a.person(JO).private_remove(conv, a.kim).unwrap();
    assert_eq!(a.person(KIM).private_find([2; 16]).unwrap(), None);
    assert_eq!(a.person(JO).private_find([2; 16]).unwrap(), Some((conv, 2)));
}

// ---- Local authority mode ------------------------------------------------

/// The server's signing key, the writer a local genesis names.
const SERVER: u8 = 60;

/// Signs a local receipt for exactly what the store asked, as the server's
/// `LocalAuthority` does, with key `n`.
struct Local(u8);
impl Releaser for Local {
    fn release(&mut self, r: &Release) -> Result<Vec<u8>, ConfirmError> {
        spaces_core::wire::local::LocalReceipt {
            group: r.group,
            message: r.message,
            content: r.content,
            readers: r.readers.clone(),
            bots: r.bots.clone(),
            epoch: r.epoch,
            revision: r.revision,
            writer: key(self.0).public_key(),
        }
        .sign(&key(self.0))
        .map_err(|_| ConfirmError::Unavailable)
    }
}

/// Mina's genesis for Atlas: local authority, or the given keepers.
fn genesis(a: &Atlas, local: bool, keepers: bool) {
    use spaces_core::wire::genesis::{GenesisRecord, Keepers};
    let signed = GenesisRecord {
        group: a.group,
        owner_device: key(MINA).public_key(),
        owner_stay: a.owner,
        writer: key(SERVER).public_key().fingerprint(),
        created_at: 1,
        keepers: keepers.then(|| Keepers {
            keeper: key(99).public_key(),
            witness: key(97).public_key(),
        }),
        local,
    }
    .signed_with(&key(MINA))
    .unwrap();
    a.person(MINA).submit_genesis(&signed).unwrap();
}

#[test]
fn a_local_group_sends_on_the_servers_local_receipt_alone() {
    let a = atlas();
    genesis(&a, true, false);
    assert!(matches!(
        a.person(MINA).authority().unwrap().0,
        spaces_store::GroupAuthority::Local { .. }
    ));
    a.parent(a.general, 1);
    let conv = [50; 16];
    assert_eq!(
        a.start_by(JO, a.jo, conv, a.general, &[], &[], &mut Local(SERVER))
            .unwrap(),
        1
    );
    let reply = a.reply(JO, a.jo, conv, 2);
    assert_eq!(
        a.person(JO)
            .private_send(conv, 1, &reply, Some(&mut Local(SERVER)))
            .unwrap(),
        2
    );
    // The same reply again: the same answer, nothing stored twice.
    assert_eq!(
        a.person(JO)
            .private_send(conv, 1, &reply, Some(&mut Local(SERVER)))
            .unwrap(),
        2
    );
    // A keeper's receipt is no confirmation here, nor one signed by a key
    // the genesis doesn't name as writer; nothing is stored.
    let other = a.reply(JO, a.jo, conv, 3);
    assert!(readers_changed(a.person(JO).private_send(
        conv,
        1,
        &other,
        Some(&mut Keeper)
    )));
    assert!(readers_changed(a.person(JO).private_send(
        conv,
        1,
        &other,
        Some(&mut Local(61))
    )));
    // No releaser at all: unconfirmed.
    assert!(matches!(
        a.person(JO).private_send(conv, 1, &other, None),
        Err(StoreError::Unconfirmed)
    ));
    assert_eq!(a.seqs(MINA, conv), vec![(1, 1), (2, 1)]);
}

#[test]
fn a_local_receipt_counts_nowhere_a_keeper_is_named_or_no_genesis_is() {
    for keepers in [false, true] {
        let a = atlas();
        if keepers {
            genesis(&a, false, true);
            assert_eq!(
                a.person(MINA).authority().unwrap().0,
                spaces_store::GroupAuthority::Keepers
            );
        } else {
            assert_eq!(
                a.person(MINA).authority().unwrap().0,
                spaces_store::GroupAuthority::Unspecified
            );
        }
        a.parent(a.general, 1);
        let conv = [51; 16];
        assert!(readers_changed(a.start_by(
            JO,
            a.jo,
            conv,
            a.general,
            &[],
            &[],
            &mut Local(SERVER)
        )));
        // The keeper's receipt still works where a keeper is named.
        if keepers {
            assert_eq!(a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap(), 1);
        }
    }
}

#[test]
fn the_creating_owners_term_starts_at_zero_for_every_member() {
    let a = atlas();
    for n in [MINA, JO, KIM] {
        assert_eq!(a.person(n).owner_term().unwrap(), 0);
    }
}

#[test]
fn an_older_genesis_without_the_local_marker_is_not_local() {
    let a = atlas();
    genesis(&a, false, false);
    assert_eq!(
        a.person(MINA).authority().unwrap().0,
        spaces_store::GroupAuthority::Unspecified
    );
    a.parent(a.general, 1);
    assert!(readers_changed(a.start_by(
        JO,
        a.jo,
        [52; 16],
        a.general,
        &[],
        &[],
        &mut Local(SERVER)
    )));
}

#[test]
fn in_a_local_group_a_stale_epoch_or_a_removed_member_or_device_is_refused_at_commit() {
    let a = atlas();
    genesis(&a, true, false);
    a.parent(a.general, 1);
    let conv = [53; 16];
    a.start_by(JO, a.jo, conv, a.general, &[a.kim], &[], &mut Local(SERVER))
        .unwrap();
    // Readers changed: Kim removed from the conversation, epoch 2.
    a.person(JO).private_remove(conv, a.kim).unwrap();
    let stale = a.reply(JO, a.jo, conv, 2);
    assert!(readers_changed(a.person(JO).private_send(
        conv,
        1,
        &stale,
        Some(&mut Local(SERVER))
    )));
    // Re-sealed: Jo sends under epoch 2.
    a.person(JO)
        .private_rekey(conv, 2, &a.sealed_now(conv, a.general, 2))
        .unwrap();
    let now = a.reply(JO, a.jo, conv, 3);
    assert_eq!(
        a.person(JO)
            .private_send(conv, 2, &now, Some(&mut Local(SERVER)))
            .unwrap(),
        2
    );
    // Jo's device revoked: nothing more from it.
    let device = a.person(JO).devices(1, None, false).unwrap().devices[0].id;
    a.apply(MINA, 40, RevokeDevice(device));
    let after = a.reply(JO, a.jo, conv, 4);
    let sent = a
        .store
        .session(a.group, &key(JO))
        .and_then(|s| s.private_send(conv, 2, &after, Some(&mut Local(SERVER))));
    assert!(sent.is_err(), "{sent:?}");
    assert_eq!(a.seqs(MINA, conv), vec![(1, 1), (2, 2)]);
}

fn rekey(a: &Atlas, conv: Id, epoch: u64) {
    let sealed = a.sealed_now(conv, a.general, epoch as u8);
    a.person(JO).private_rekey(conv, epoch, &sealed).unwrap();
}

fn epochs(keys: &[spaces_store::PrivateKey]) -> Vec<u64> {
    keys.iter().map(|k| k.epoch).collect()
}

/// A reply from Jo under `epoch`.
fn say(a: &Atlas, conv: Id, epoch: u64, id: u8) {
    let reply = a.reply(JO, a.jo, conv, id);
    a.person(JO)
        .private_send(conv, epoch, &reply, Some(&mut Keeper))
        .unwrap();
}

/// Every epoch `n` gets a key record for from `private.keys`, looking at
/// `take` epochs a page.
fn paged_keys(a: &Atlas, n: u8, conv: Id, take: usize) -> Vec<u64> {
    let mut all = Vec::new();
    let mut after = 0;
    loop {
        let (keys, next) = a
            .person(n)
            .private_keys_after(conv, after, take, Some(&mut Cleared))
            .unwrap();
        all.extend(epochs(&keys));
        match next {
            Some(next) => {
                assert!(next > after);
                after = next;
            }
            None => return all,
        }
    }
}

/// `private.keys` pages (#267) give exactly the key records `private.open`
/// gives, each once, past the cursor by epoch: never a record of an epoch
/// whose replies the reader can't read now. An epoch added between pages
/// comes later, once; a reader removed is refused on every page.
#[test]
fn key_records_page_by_epoch_and_never_give_more_than_open() {
    let a = atlas();
    a.parent(a.general, 1);
    let conv = [53; 16];
    a.start(JO, a.jo, conv, a.general, &[], &[]).unwrap();
    // A reply in each epoch: 2 with Kim, 3 without, 4 with her again.
    a.person(JO).private_add(conv, a.kim).unwrap();
    rekey(&a, conv, 2);
    say(&a, conv, 2, 62);
    a.person(JO).private_remove(conv, a.kim).unwrap();
    rekey(&a, conv, 3);
    say(&a, conv, 3, 63);
    a.person(JO).private_add(conv, a.kim).unwrap();
    rekey(&a, conv, 4);
    say(&a, conv, 4, 64);

    // Kim, removed and added again, reads from her return: epoch 4 only,
    // as `private.open` gives her, and never epoch 2 from before.
    let open = a.key_epochs(KIM, conv);
    assert_eq!(open, [4]);
    for take in [1, 2] {
        assert_eq!(paged_keys(&a, KIM, conv, take), open);
    }
    // Jo reads every epoch, by either read.
    assert_eq!(a.key_epochs(JO, conv), [1, 2, 3, 4]);
    assert_eq!(paged_keys(&a, JO, conv, 1), [1, 2, 3, 4]);

    // Two a page; an epoch added between pages comes later, once.
    let page = |n: u8, after: u64, take: usize| {
        a.person(n)
            .private_keys_after(conv, after, take, Some(&mut Cleared))
    };
    let (keys, next) = page(JO, 0, 2).unwrap();
    assert_eq!((epochs(&keys), next), (vec![1, 2], Some(2)));
    a.person(JO).private_remove(conv, a.kim).unwrap();
    rekey(&a, conv, 5);
    say(&a, conv, 5, 65);
    let (keys, next) = page(JO, 2, 2).unwrap();
    assert_eq!((epochs(&keys), next), (vec![3, 4], Some(4)));
    let (keys, next) = page(JO, 4, 2).unwrap();
    assert_eq!((epochs(&keys), next), (vec![5], None));
    assert_eq!(keys[0].record, vec![5; 8]);
    assert_eq!(a.key_epochs(JO, conv), [1, 2, 3, 4, 5]);

    // Kim, no longer a reader, gets nothing on any page.
    for after in [0, 2] {
        assert!(denied(page(KIM, after, 2)));
    }
}
