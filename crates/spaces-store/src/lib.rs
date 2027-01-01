//! Local, synchronous service. The caller controls a private data root.
//! A local session requires a private key. Remote sessions require a verified
//! socket proof and current membership in the selected Group.
mod account;
#[cfg(any(test, feature = "test-verifier"))]
pub use account::testing;
pub use account::{
    AccountVerifier, Endpoint, Last, Linked, ListEvidence, ListRefusal, NetVerifier, Redemption,
    Refusal as AccountRefusal, Revoked, Unavailable, CHALLENGE_LIFETIME, COMPUTER, GRACE,
};
mod apply;
mod approvals;
mod before;
pub use approvals::{Release, Releaser};
mod requests;
pub use requests::{AbilityRight, Refusal};
mod devices;
mod opened;
pub use devices::{Device, Devices};
mod bot_keys;
pub use bot_keys::BoundBot;
mod bots;
pub use bots::{BotIdentity, BotSession, Sent};
pub use private::{
    Authority, EpochKey, PrivateEntry, PrivateKey, PrivateMark, PrivateOpen, PrivatePlace,
    PrivateRow, Refused, Replier, SealDevice,
};
mod current;
mod departure;
pub use departure::Departed;
mod changes;
pub use changes::NewWords;
mod channel_prefs;
mod clock;
mod exchange;
mod files;
mod genesis;
mod identity;
mod limits;
mod managed;
mod message_body;
mod message_files;
pub use exchange::{Ack, Extra, Lookup, RemoteSession};
pub use genesis::{Authority as GroupAuthority, StoredGenesis, Transfer as OwnerTransfer};
pub use limits::{GroupLimits, GroupUsage};
pub use managed::{
    Initialization, ManagedGrant, ManagedRoster, ManagedStore, RevokeEndpointOutcome, RosterPart,
    Settlement, StageReceipt, StageRequest,
};
pub use message_body::BodyBytes;
pub use message_files::{FileBytes, Upload, UPLOAD_TTL};
pub use visibility::Changes as VisibilityChanges;
mod owner;
pub use owner::{Commit, Confirm, ConfirmError};
mod pictures;
mod private;
mod private_abilities;
pub use private_abilities::{DeviceAbilities, EpochMark};
mod reactions;
mod read_state;
pub use read_state::ReadPlace;
mod recovery;
mod retention;
mod rights;
pub use rights::Answers;
#[cfg(test)]
mod disk_full_tests;
#[cfg(test)]
mod long_names_tests;
#[cfg(test)]
mod prune_tests;
#[cfg(test)]
mod side_by_side;
mod stream;
pub use stream::News;
mod unread;
mod upgrade;
pub use retention::MAX_DAYS as MAX_RETENTION_DAYS;
mod version;
mod view;
mod visibility;

pub use apply::{NameRule, PendingBot, Receipt};
pub use view::{Bot, Channel, Info, Person, Roster, View};

pub use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use spaces_core::{bootstrap_hash, read_label, Error::*, Id, PublicKey};
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Policy(#[from] spaces_core::Error),
    #[error("storage_unavailable")]
    Storage(#[from] rusqlite::Error),
    #[error("storage_unavailable")]
    Io(#[from] std::io::Error),
    #[error("busy")]
    Busy,
    #[error("invalid_storage")]
    Invalid,
    #[error("randomness_unavailable")]
    Random,
    /// A private send or key record named an epoch that is no longer
    /// current, or the current epoch has no key record yet.
    #[error("readers_changed")]
    ReadersChanged,
    /// A restricted send the keeper did not release to every reader now:
    /// nothing was stored. It may be retried with the same bytes.
    #[error("unconfirmed")]
    Unconfirmed,
    /// An account-device action or login refused by name; nothing was stored.
    #[error(transparent)]
    Account(account::Refusal),
    /// A file request the caller can fix: a bad name, type, size or offset,
    /// a hash mismatch, or a send naming an upload that is not complete.
    /// Nothing was stored.
    #[error("invalid_request")]
    Request,
    /// The upload expired, or the message (and so its files) is gone.
    #[error("gone")]
    Gone,
    /// What a bot answers or acts on has other words by now. It starts again
    /// with them. Nothing was stored.
    #[error("question_changed")]
    QuestionChanged,
    /// What a bot answers or acts on was removed or is no longer kept.
    #[error("question_removed")]
    QuestionRemoved,
    /// The bot answered this question already.
    #[error("question_answered")]
    QuestionAnswered,
    /// This device was sealed to an epoch whose content needs abilities it
    /// no longer has (`docs/groups-wire-caps.md` 8.2): update to read it.
    #[error("update_required")]
    UpdateRequired,
}
pub type Result<T> = std::result::Result<T, Error>;

/// Tests of dependents only (feature `test-spawn-guard`): hold this while
/// starting a child process. Until the child calls `exec` it holds a copy of
/// every file the test process has open, another test's service lock too;
/// no service lock is taken in this process while it is held. Keep it across
/// `Command::spawn`, which returns once the child has called `exec`, or
/// across `status` and `output`.
#[cfg(feature = "test-spawn-guard")]
pub fn starting_children() -> std::sync::RwLockWriteGuard<'static, ()> {
    files::SPAWNING.write().unwrap_or_else(|e| e.into_inner())
}

impl Error {
    /// Whether the server answered with this, and the Group's file is sound.
    /// The others are a fault of the file, the disk or the system.
    pub(crate) fn is_answer(&self) -> bool {
        match self {
            Self::Policy(_)
            | Self::ReadersChanged
            | Self::Unconfirmed
            | Self::Account(_)
            | Self::Request
            | Self::Gone
            | Self::QuestionChanged
            | Self::QuestionRemoved
            | Self::QuestionAnswered
            | Self::UpdateRequired => true,
            Self::Storage(_) | Self::Io(_) | Self::Busy | Self::Invalid | Self::Random => false,
        }
    }

    /// What is wrong, for whoever runs the server.
    fn reason(&self) -> String {
        match self {
            Self::Storage(e) => e.to_string(),
            Self::Io(e) => e.to_string(),
            Self::Invalid => "its file is missing, damaged or from a newer version".into(),
            other => other.to_string(),
        }
    }

    /// A full disk or a failing one: SQLite's `SQLITE_FULL` or `SQLITE_IOERR`,
    /// or a file operation that failed with a disk-full, quota, or I/O error.
    /// A failure inside a transaction rolls back; one during a post-commit
    /// flush or sync leaves the outcome unknown, so retry the same operation.
    pub fn is_disk_fault(&self) -> bool {
        use rusqlite::ErrorCode::{DiskFull, SystemIoFailure};
        match self {
            Self::Storage(rusqlite::Error::SqliteFailure(e, _)) => {
                matches!(e.code, DiskFull | SystemIoFailure)
            }
            Self::Io(e) => is_disk_io(e),
            _ => false,
        }
    }
}

fn is_disk_io(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::StorageFull {
        return true;
    }
    let Some(code) = err.raw_os_error() else {
        return false;
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // EIO, ENOSPC, EDQUOT.
        matches!(code, 5 | 28 | 122)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    {
        // EIO, ENOSPC, EDQUOT.
        matches!(code, 5 | 28 | 69)
    }
    #[cfg(windows)]
    {
        // ERROR_HANDLE_DISK_FULL, ERROR_DISK_FULL, ERROR_IO_DEVICE.
        matches!(code, 39 | 112 | 1117)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        windows,
    )))]
    {
        let _ = code;
        false
    }
}

pub fn random_id() -> Result<Id> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Error::Random)?;
    Ok(id)
}

/// Calls for different Groups can run side by side; those for one Group wait
/// for each other.
pub struct Service {
    spaces: PathBuf,
    /// Which Groups there are. Held for a moment, never while waiting for a
    /// Group: see [`opened`].
    catalog: Mutex<Connection>,
    opened: opened::Opened,
    _lock: File,
}

#[derive(Debug, PartialEq)]
pub struct Created {
    pub group: Id,
    pub owner: Id,
    pub general: Id,
}

// A short-lived, stack-only session source; boxing the grant would only add
// an allocation per request.
#[allow(clippy::large_enum_variant)]
enum Source<'a> {
    Local(&'a Service),
    Managed(&'a ManagedStore, ManagedGrant),
}

pub struct Session<'a> {
    source: Source<'a>,
    group: Id,
    key: PublicKey,
}

enum Principal {
    Person { id: Id, device: Id, role: String },
    Bot(Id),
}

impl Session<'_> {
    fn principal(&self, db: &Connection) -> Result<Principal> {
        let key = self.key.as_bytes().as_slice();
        let person = db
            .query_row(
                "SELECT m.id,d.id,m.role FROM devices d JOIN members m ON m.id=d.member_id
             WHERE d.pub=? AND NOT d.revoked AND m.active",
                [key],
                |r| {
                    Ok(Principal::Person {
                        id: r.get(0)?,
                        device: r.get(1)?,
                        role: r.get(2)?,
                    })
                },
            )
            .optional()?;
        if let Some(person) = person {
            // F3: an account device past its `fresh until` is suspended and
            // opens no ordinary session (`Login::AccountOpen` recovers it).
            if let Principal::Person { device, .. } = &person {
                if account::suspended(db, *device, clock::now())? {
                    return Err(Denied.into());
                }
            }
            return Ok(person);
        }
        db.query_row("SELECT id FROM active_bots WHERE pub=?", [key], |r| {
            Ok(Principal::Bot(r.get(0)?))
        })
        .optional()?
        .ok_or(Denied.into())
    }
}

fn seed(
    tx: &Connection,
    group: Id,
    actor: &[u8],
    op: Id,
    hash: [u8; 32],
    name: &str,
    display: &str,
) -> Result<Created> {
    let owner = random_id()?;
    let general = random_id()?;
    tx.execute(
        "INSERT INTO space(singleton,id,name,revision) VALUES(1,?,?,1)",
        params![group, name],
    )?;
    tx.execute(
        "INSERT INTO members(id,display,role) VALUES(?,?,'owner')",
        params![owner, display],
    )?;
    tx.execute(
        "INSERT INTO devices(id,member_id,pub) VALUES(?,?,?)",
        params![random_id()?, owner, actor],
    )?;
    tx.execute(
        "INSERT INTO channels(id,name,is_general) VALUES(?,'general',1)",
        [general],
    )?;
    tx.execute(
        "INSERT INTO receipts VALUES(?,?,?,?,1)",
        params![actor, op, hash, general],
    )?;
    genesis::allow(tx)?;
    Ok(Created {
        group,
        owner,
        general,
    })
}

fn install_schema(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    tx.execute_batch(include_str!("schema.sql"))?;
    tx.execute_batch(include_str!("permissions.sql"))?;
    exchange::ensure_retirement(tx)?;
    upgrade::install(tx)
}

impl Service {
    /// Open a private, already provisioned directory whose own entry is durable.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let (spaces, catalog, lock) = files::open(root.as_ref())?;
        Ok(Self {
            spaces,
            catalog: Mutex::new(catalog),
            opened: Default::default(),
            _lock: lock,
        })
    }

    fn catalog(&self) -> MutexGuard<'_, Connection> {
        self.catalog.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ready(&self, group: Id) -> Result<bool> {
        Ok(self.catalog().query_row(
            "SELECT EXISTS(SELECT 1 FROM groups WHERE id=? AND ready)",
            [group],
            |r| r.get(0),
        )?)
    }

    /// Open and check a published Group's file. Use [`Self::with`] instead.
    fn database(&self, group: Id) -> Result<Connection> {
        if !self.ready(group)? {
            return Err(Denied.into());
        }
        let db = files::database(&self.spaces, group, false, |_| Ok(()))?;
        files::enable_wal(&db)?;
        Ok(db)
    }

    /// Run `f` on the one opened file of `group`. `f` authorizes for itself.
    fn with<T>(&self, group: Id, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        self.opened.hold(group, |held| {
            held.with(&self.spaces, || self.database(group), f)
        })
    }

    /// Remove the files from before an update that are a week old. Call this on
    /// start and once a day.
    pub fn remove_old_copies(&self) -> Result<()> {
        let groups = self
            .catalog()
            .prepare("SELECT id FROM groups WHERE ready")?
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<Vec<Id>, _>>()?;
        for group in groups {
            let file = files::space(&self.spaces, group);
            if let Err(fault) = self.opened.hold(group, |_| before::remove_old(&file)) {
                let (group, why) = (hex::encode(group), fault.reason());
                eprintln!(
                    "The file of Group {group} from before the update could not be removed: {why}."
                );
            }
        }
        Ok(())
    }

    /// Close `group`'s file. The next request opens and checks it again.
    pub fn close(&self, group: Id) {
        self.opened.close(group);
    }

    pub fn session(&self, group: Id, key: &SoftwareKey) -> Result<Session<'_>> {
        let session = Session {
            source: Source::Local(self),
            group,
            key: key.public_key(),
        };
        self.with(group, |db| session.principal(db))?;
        Ok(session)
    }

    /// The trusted local operator may create Groups. Keep the same operation ID
    /// across interruptions to resume an unpublished file or recover the receipt.
    pub fn create(
        &mut self,
        key: &SoftwareKey,
        op: Id,
        name: &str,
        display: &str,
    ) -> Result<Created> {
        self.create_with_sync(key, op, name, display, files::sync_directory)
    }

    fn create_with_sync(
        &mut self,
        key: &SoftwareKey,
        op: Id,
        name: &str,
        display: &str,
        sync_directory: impl FnMut(&Path) -> Result<()>,
    ) -> Result<Created> {
        self.bootstrap(
            (key.public_key(), key.public_key(), None),
            op,
            name,
            display,
            None,
            sync_directory,
        )
    }

    fn bootstrap(
        &self,
        (creator, public, intent): (PublicKey, PublicKey, Option<[u8; 32]>),
        op: Id,
        name: &str,
        display: &str,
        limits: Option<GroupLimits>,
        mut sync_directory: impl FnMut(&Path) -> Result<()>,
    ) -> Result<Created> {
        let name = read_label(name)?;
        let display = read_label(display)?;
        let hash = match limits {
            Some(policy) => spaces_core::limited_bootstrap_hash(
                &name,
                &display,
                policy.version,
                policy.max_people,
                policy.max_bytes,
                policy.read_only,
            ),
            None => intent.unwrap_or_else(|| bootstrap_hash(&name, &display)),
        };
        let grant = creator.as_bytes().as_slice();
        let actor = public.as_bytes().as_slice();
        let catalog = self.catalog();
        let pending = catalog
            .query_row(
                "SELECT id,intent FROM groups WHERE actor=? AND op=?",
                params![grant, op],
                |r| Ok((r.get::<_, Id>(0)?, r.get::<_, [u8; 32]>(1)?)),
            )
            .optional()?;
        let group = match pending {
            Some((group, intent)) if intent == hash => group,
            Some(_) => return Err(Conflict.into()),
            None => {
                // Never reserve an unpublished catalog slot for a policy
                // the file cannot store.
                if let Some(policy) = limits {
                    policy.validate()?;
                }
                let id = random_id()?;
                catalog.execute(
                    "INSERT INTO groups VALUES(?,?,?,?,0)",
                    params![id, grant, op, hash],
                )?;
                id
            }
        };
        drop(catalog);
        let receipt = |db: &Connection| -> Result<Created> {
            db.query_row(
                "SELECT d.member_id,r.result FROM receipts r JOIN devices d ON r.actor=d.pub
                 JOIN members m ON m.id=d.member_id JOIN channels c ON c.id=r.result
                 WHERE r.actor=? AND r.op=? AND r.intent=? AND r.revision=1
                   AND c.is_general AND m.active AND NOT d.revoked",
                params![actor, op, hash],
                |r| {
                    Ok(Created {
                        group,
                        owner: r.get(0)?,
                        general: r.get(1)?,
                    })
                },
            )
            .optional()?
            .ok_or(Denied.into())
        };
        self.opened.hold(group, |held| {
            // Read here: the same operation may just have published it.
            if self.ready(group)? {
                return held.with(&self.spaces, || self.database(group), |db| receipt(db));
            }
            // The operator provisions the root. Its entries include both the
            // catalog and spaces/, even after an interrupted first creation.
            files::checkpoint(&self.catalog())?;
            sync_directory(self.spaces.parent().ok_or(Error::Invalid)?)?;
            let mut db = files::database(&self.spaces, group, true, |db| receipt(db).map(|_| ()))?;
            let initialize = files::empty(&db)?;
            if initialize {
                files::enable_wal(&db)?;
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                install_schema(&tx)?;
                seed(&tx, group, actor, op, hash, &name, &display)?;
                if let Some(policy) = limits {
                    policy.install(&tx)?;
                }
                tx.commit()?;
            }
            files::verify(&db, group)?;
            let created = receipt(&db)?;
            if !initialize {
                files::enable_wal(&db)?;
            }
            // Repeat every barrier on retry, even if the receipt already exists.
            let directory = self.spaces.join(hex::encode(group));
            files::flush_group(db, &directory)?;
            sync_directory(&directory)?;
            sync_directory(&self.spaces)?;
            self.catalog()
                .execute("UPDATE groups SET ready=1 WHERE id=?", [group])?;
            Ok(created)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(service: &Service) -> Id {
        service
            .catalog()
            .query_row(
                "SELECT id FROM groups WHERE NOT ready AND (SELECT count(*) FROM groups)=1",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    #[cfg(unix)]
    fn publication_stops_at_root_under_search_only_parent() {
        use std::fs::{self, Permissions};
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("data");
        fs::create_dir(&root).unwrap();
        let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let mut calls = Vec::new();
        fs::set_permissions(tmp.path(), Permissions::from_mode(0o100)).unwrap();
        let result = Service::open(&root).and_then(|mut service| {
            service.create_with_sync(&key, [1; 16], "Atlas", "Mina", |path| {
                calls.push(path.to_owned());
                files::sync_directory(path)
            })
        });
        fs::set_permissions(tmp.path(), Permissions::from_mode(0o700)).unwrap();
        let group = result.unwrap().group;
        let spaces = root.join("spaces");
        assert_eq!(calls, [root, spaces.join(hex::encode(group)), spaces]);
    }

    #[test]
    fn interrupted_publication_retries_the_same_reservation_and_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("new").join("data");
        assert!(Service::open(&root).is_err());
        assert!(!root.exists());
        std::fs::create_dir_all(&root).unwrap();
        let key = SoftwareKey::from_secret_bytes(&[1; 32]).unwrap();
        let op = [2; 16];
        let mut service = Service::open(&root).unwrap();
        let spaces = service.spaces.clone();
        let boundary = spaces.parent().unwrap();
        let fail_at = |target: &Path, path: &Path| {
            if path == target {
                return Err(Error::Io(std::io::Error::other("injected sync failure")));
            }
            files::sync_directory(path)
        };
        let first = service.create_with_sync(&key, op, "Atlas", "Mina", |p| fail_at(boundary, p));
        assert!(matches!(first, Err(Error::Io(_))));
        let group = pending(&service);
        let directory = spaces.join(hex::encode(group));
        assert!(!directory.exists());
        drop(service);

        let mut service = Service::open(&root).unwrap();
        let mut calls = Vec::new();
        let second = service.create_with_sync(&key, op, "Atlas", "Mina", |p| {
            calls.push(p.to_owned());
            fail_at(&spaces, p)
        });
        assert!(matches!(second, Err(Error::Io(_))));
        assert_eq!(
            calls,
            [boundary.to_owned(), directory.clone(), spaces.clone()]
        );
        assert_eq!(pending(&service), group);
        assert!(matches!(
            service.session(group, &key),
            Err(Error::Policy(Denied))
        ));
        drop(service);

        let db = Connection::open(directory.join("space.sqlite")).unwrap();
        let saved = db
            .query_row(
                "SELECT member_id,result FROM devices JOIN receipts ON pub=actor WHERE op=?",
                [op],
                |row| {
                    Ok(Created {
                        group,
                        owner: row.get(0)?,
                        general: row.get(1)?,
                    })
                },
            )
            .unwrap();
        drop(db);
        let mut service = Service::open(&root).unwrap();
        let mut retried = Vec::new();
        let result = service
            .create_with_sync(&key, op, "Atlas", "Mina", |p| {
                retried.push(p.to_owned());
                files::sync_directory(p)
            })
            .unwrap();
        assert_eq!(retried, calls);
        assert_eq!(result, saved);
        assert_eq!(service.create(&key, op, "Atlas", "Mina").unwrap(), saved);
        assert_eq!(std::fs::read_dir(&spaces).unwrap().count(), 1);
        let view = service.session(group, &key).unwrap().view().unwrap();
        assert_eq!(view.people.unwrap().me, saved.owner);
        assert_eq!(view.channels[0].id, saved.general);
    }
}
