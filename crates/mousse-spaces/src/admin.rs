//! Owner-only local admin socket for `serve --managed`. The colocated Plus
//! supervisor stages Spaces through it while the server holds the managed
//! root. A Unix domain socket (mode 0600, same-uid peers only) or, on
//! Windows, a local named pipe with an owner-only DACL. Never TCP.
//!
//! Frames: 4-byte big-endian length, then one canonical CBOR map. Requests
//! are 1..=4096 bytes, replies at most 1024. See the README for the fields.
use crate::dispatch::{Backend, Engine};
use mousse_net_core::cbor::{self, Fields, Value};
use spaces_core::{
    pass::{IssuerKeys, SignedEnvelope},
    Id,
};
use spaces_store::{GroupLimits, StageReceipt, StageRequest};
use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Mutex,
    task::JoinSet,
    time::timeout,
};

pub const REQUEST_MAX: usize = 4096;
pub const REPLY_MAX: usize = 1024;
/// Largest signed assignment receipt accepted, as for `plus-space-store`.
pub const RECEIPT_MAX: usize = 2048;
const DEADLINE: Duration = Duration::from_secs(5);
const CONNECTIONS: usize = 4;
const REQUESTS: usize = 16;

/// The managed engine, shared with the admin listener.
pub struct Admin {
    pub(crate) engine: Arc<Mutex<Engine>>,
}

/// A bound admin listener; `run` serves it until `stop`.
pub struct AdminListener {
    engine: Arc<Mutex<Engine>>,
    inner: platform::Listener,
}

impl Admin {
    /// Bind the admin endpoint at `path`: a filesystem path on Unix, a
    /// `\\.\pipe\NAME` on Windows. A network address is refused.
    pub fn bind(self, path: &Path) -> io::Result<AdminListener> {
        let text = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        if text.parse::<std::net::SocketAddr>().is_ok() || text.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(AdminListener {
            engine: self.engine,
            inner: platform::Listener::bind(path)?,
        })
    }
}

impl AdminListener {
    pub async fn run(mut self, stop: impl Future<Output = ()>) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        tokio::pin!(stop);
        loop {
            tokio::select! {
                _ = &mut stop => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                accepted = self.inner.accept(), if tasks.len() < CONNECTIONS => {
                    if let Some(stream) = accepted? {
                        tasks.spawn(serve(stream, self.engine.clone()));
                    }
                }
            }
        }
        tasks.shutdown().await;
        drop(self.engine.lock().await);
        Ok(())
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, engine: Arc<Mutex<Engine>>) {
    for _ in 0..REQUESTS {
        let Ok(Ok(Some(body))) = timeout(DEADLINE, read_frame(&mut stream, REQUEST_MAX)).await
        else {
            return;
        };
        let guard = engine.clone().lock_owned().await;
        let Ok(reply) = tokio::task::spawn_blocking(move || {
            let mut guard = guard;
            cbor::encode(&respond(&mut guard, &body, now_ms()))
        })
        .await
        else {
            return;
        };
        if reply.len() > REPLY_MAX
            || !matches!(
                timeout(DEADLINE, write_frame(&mut stream, &reply)).await,
                Ok(Ok(()))
            )
        {
            return;
        }
    }
}

/// Read one frame; `None` on a clean end of stream.
pub async fn read_frame<S: AsyncRead + Unpin>(
    s: &mut S,
    max: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 4];
    match s.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_be_bytes(header) as usize;
    if !(1..=max).contains(&n) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; n];
    s.read_exact(&mut body).await?;
    Ok(Some(body))
}

pub async fn write_frame<S: AsyncWrite + Unpin>(s: &mut S, body: &[u8]) -> io::Result<()> {
    s.write_all(&(body.len() as u32).to_be_bytes()).await?;
    s.write_all(body).await?;
    s.flush().await
}

/// Send one request to the admin endpoint at `path` and return the reply.
pub async fn call(path: &Path, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut s = platform::connect(path).await?;
    write_frame(&mut s, request).await?;
    read_frame(&mut s, REPLY_MAX)
        .await?
        .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| d.as_millis().try_into().ok())
        .unwrap_or(0)
}

fn error(code: &str) -> Value {
    Value::Map(vec![
        (1, Value::Text("error".into())),
        (6, Value::Text(code.into())),
    ])
}

fn receipt(status: &str, r: StageReceipt) -> Value {
    Value::Map(vec![
        (1, Value::Text(status.into())),
        (2, Value::Bytes(r.space_id.to_vec())),
        (3, Value::Uint(r.epoch)),
        (4, Value::Bytes(r.job_id.to_vec())),
        (5, Value::Bytes(r.handle.to_vec())),
    ])
}

fn respond(engine: &mut Engine, body: &[u8], now: u64) -> Value {
    let Backend::Managed(m) = &mut engine.backend else {
        return error("not_managed");
    };
    let Ok(mut f) = Fields::decode(body) else {
        return error("invalid_request");
    };
    let (Ok(op), Ok(space)) = (f.text(1), f.fixed::<16>(2)) else {
        return error("invalid_request");
    };
    match op.as_str() {
        "status" => {
            if f.finish().is_err() {
                return error("invalid_request");
            }
            match m.store.assignment(space) {
                Ok(Some(r)) => receipt("staged", r),
                Ok(None) => Value::Map(vec![
                    (1, Value::Text("none".into())),
                    (2, Value::Bytes(space.to_vec())),
                ]),
                Err(_) => error("storage_unavailable"),
            }
        }
        "stage" => {
            let (Ok(epoch), Ok(raw)) = (f.uint(3), f.bytes(4)) else {
                return error("invalid_request");
            };
            if f.finish().is_err() || raw.len() > RECEIPT_MAX {
                return error("invalid_request");
            }
            // Idempotent per (spaceId, epoch): a completed stage answers as is.
            match m.store.assignment(space) {
                Ok(Some(r)) if r.epoch == epoch => return receipt("exists", r),
                Ok(_) => {}
                Err(_) => return error("storage_unavailable"),
            }
            let Some(request) = verify(&raw, &m.issuers, &m.node_id, &m.boot_id, now)
                .filter(|r| r.space_id == space && r.epoch == epoch)
            else {
                return error("invalid_receipt");
            };
            match m.store.stage(request) {
                Ok(r) => receipt("staged", r),
                Err(spaces_store::Error::Busy) => error("busy"),
                Err(_) => error("stage_refused"),
            }
        }
        _ => error("invalid_request"),
    }
}

/// Verify a `mousse-spaces-assignment-v1` stage record exactly as
/// `plus-space-store` does, with the issuer chosen by key ID among the
/// pinned keys.
pub(crate) fn verify(
    raw: &[u8],
    issuers: &IssuerKeys,
    node: &[u8; 32],
    boot: &Id,
    now: u64,
) -> Option<StageRequest> {
    let env = SignedEnvelope::decode(raw).ok()?;
    let mut f = Fields::decode(&env.record).ok()?;
    if f.text(1).ok()? != "mousse-spaces-assignment-v1" {
        return None;
    }
    let issuer = issuers.find(&f.fixed::<8>(2).ok()?)?;
    env.verify(issuer).ok()?;
    if f.fixed::<32>(3).ok()? != *node || f.fixed::<16>(4).ok()? != *boot {
        return None;
    }
    let space_id = f.fixed(5).ok()?;
    let epoch = f.uint(6).ok()?;
    if f.text(7).ok()? != "stage" {
        return None;
    }
    let mut limits = Fields::decode(&cbor::encode(&f.optional(8)?)).ok()?;
    let max_people = limits.uint(1).ok()?;
    let max_bytes = limits.uint(2).ok()?;
    limits.finish().ok()?;
    let version = f.uint(9).ok()?;
    let until = f.uint(10).ok()?;
    if epoch != 1
        || version != 1
        || max_people == 0
        || max_bytes == 0
        || now == 0
        || !(1..=30_000).contains(&until.checked_sub(now)?)
        || f.uint(11).ok()? != 1
    {
        return None;
    }
    let job_id = f.fixed(12).ok()?;
    f.finish().ok()?;
    Some(StageRequest {
        space_id,
        epoch,
        job_id,
        limits: GroupLimits {
            version,
            max_people,
            max_bytes,
            read_only: false,
        },
    })
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};

    pub struct Listener {
        listener: UnixListener,
        uid: u32,
        _path: PathBuf,
    }
    impl Listener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            // Replace only a stale socket; never another kind of file.
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if !meta.file_type().is_socket() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                std::fs::remove_file(path)?;
            }
            let listener = UnixListener::bind(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            let uid = std::fs::metadata(path)?.uid();
            Ok(Self {
                listener,
                uid,
                _path: path.into(),
            })
        }
        pub async fn accept(&mut self) -> io::Result<Option<UnixStream>> {
            let (stream, _) = self.listener.accept().await?;
            // Refuse every other user, root included.
            Ok(stream
                .peer_cred()
                .is_ok_and(|c| c.uid() == self.uid)
                .then_some(stream))
        }
    }
    pub async fn connect(path: &Path) -> io::Result<UnixStream> {
        UnixStream::connect(path).await
    }
}

// The owner-only pipe DACL needs Win32 FFI; the scope is this module only.
#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use super::*;
    use std::{ffi::c_void, os::windows::ffi::OsStrExt};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
    };

    /// Owner only: a protected DACL with one entry for the owner.
    const SDDL: &str = "D:P(A;;GA;;;OW)";

    struct Descriptor(PSECURITY_DESCRIPTOR);
    unsafe impl Send for Descriptor {}
    unsafe impl Sync for Descriptor {}
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    pub struct Listener {
        name: PathBuf,
        next: NamedPipeServer,
        sd: Descriptor,
    }

    fn local(path: &Path) -> io::Result<()> {
        let text = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        let name = text
            .strip_prefix(r"\\.\pipe\")
            .ok_or(io::ErrorKind::InvalidInput)?;
        if name.is_empty() || name.contains('\\') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }

    fn create(name: &Path, sd: &Descriptor, first: bool) -> io::Result<NamedPipeServer> {
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let mut options = ServerOptions::new();
        options
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .max_instances(super::CONNECTIONS + 1);
        // SAFETY: attrs and the descriptor outlive the call.
        unsafe {
            options.create_with_security_attributes_raw(
                name,
                &mut attrs as *mut SECURITY_ATTRIBUTES as *mut c_void,
            )
        }
    }

    impl Listener {
        pub fn bind(path: &Path) -> io::Result<Self> {
            local(path)?;
            let wide: Vec<u16> = std::ffi::OsStr::new(SDDL)
                .encode_wide()
                .chain([0])
                .collect();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: a valid NUL-terminated string and an out pointer.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let sd = Descriptor(sd);
            let next = create(path, &sd, true)?;
            Ok(Self {
                name: path.into(),
                next,
                sd,
            })
        }
        pub async fn accept(&mut self) -> io::Result<Option<NamedPipeServer>> {
            self.next.connect().await?;
            let fresh = create(&self.name, &self.sd, false)?;
            Ok(Some(std::mem::replace(&mut self.next, fresh)))
        }
    }
    pub async fn connect(path: &Path) -> io::Result<NamedPipeClient> {
        local(path)?;
        ClientOptions::new().open(path)
    }
}
