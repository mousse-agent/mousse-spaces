//! Local, synchronous service. The caller controls a private data root.
//! Session construction needs possession of a local key and has no remote endpoint.
mod apply;
mod files;
mod view;

pub use apply::Receipt;
pub use view::{Bot, Channel, Info, Person, Roster, View};

pub use mousse_net_core::identity::SoftwareKey;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use spaces_core::{bootstrap_hash, label, Error::*, Id, PublicKey};
use std::{
    fs::File,
    path::{Path, PathBuf},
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
}
pub type Result<T> = std::result::Result<T, Error>;

pub fn random_id() -> Result<Id> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| Error::Random)?;
    Ok(id)
}

pub struct Service {
    spaces: PathBuf,
    catalog: Connection,
    _lock: File,
}

#[derive(Debug, PartialEq)]
pub struct Created {
    pub group: Id,
    pub owner: Id,
    pub general: Id,
}

pub struct Session<'a> {
    service: &'a Service,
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
            return Ok(person);
        }
        db.query_row("SELECT id FROM active_bots WHERE pub=?", [key], |r| {
            Ok(Principal::Bot(r.get(0)?))
        })
        .optional()?
        .ok_or(Denied.into())
    }
}

impl Service {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let (spaces, catalog, lock) = files::open(root.as_ref())?;
        Ok(Self {
            spaces,
            catalog,
            _lock: lock,
        })
    }

    fn database(&self, group: Id) -> Result<Connection> {
        let ready: bool = self.catalog.query_row(
            "SELECT EXISTS(SELECT 1 FROM groups WHERE id=? AND ready)",
            [group],
            |r| r.get(0),
        )?;
        if !ready {
            return Err(Denied.into());
        }
        let db = files::database(&self.spaces, group, false)?;
        files::verify(&db, group)?;
        files::enable_wal(&db)?;
        Ok(db)
    }

    pub fn session(&self, group: Id, key: &SoftwareKey) -> Result<Session<'_>> {
        let session = Session {
            service: self,
            group,
            key: key.public_key(),
        };
        session.principal(&self.database(group)?)?;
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
        let name = label(name)?;
        let display = label(display)?;
        let hash = bootstrap_hash(&name, &display);
        let public = key.public_key();
        let actor = public.as_bytes().as_slice();
        let pending = self
            .catalog
            .query_row(
                "SELECT id,intent,ready FROM groups WHERE actor=? AND op=?",
                params![actor, op],
                |r| {
                    Ok((
                        r.get::<_, Id>(0)?,
                        r.get::<_, [u8; 32]>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                },
            )
            .optional()?;
        let (group, ready) = match pending {
            Some((group, intent, ready)) if intent == hash => (group, ready),
            Some(_) => return Err(Conflict.into()),
            None => {
                let id = random_id()?;
                self.catalog.execute(
                    "INSERT INTO groups VALUES(?,?,?,?,0)",
                    params![id, actor, op, hash],
                )?;
                (id, false)
            }
        };
        let mut db = files::database(&self.spaces, group, !ready)?;
        let initialize = !ready && files::empty(&db)?;
        if initialize {
            files::enable_wal(&db)?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(include_str!("schema.sql"))?;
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
            tx.commit()?;
        }
        files::verify(&db, group)?;
        let created = db
            .query_row(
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
            .ok_or(Denied)?;
        if !initialize {
            files::enable_wal(&db)?;
        }
        if !ready {
            self.catalog
                .execute("UPDATE groups SET ready=1 WHERE id=?", [group])?;
        }
        Ok(created)
    }
}
