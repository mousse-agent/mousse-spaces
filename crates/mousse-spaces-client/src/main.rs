//! One trusted working directory, one ordered pipe, one live request at a time.
mod groups;
mod profile;
#[cfg(test)]
mod tests;

use profile::Profile;
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use spaces_client::Error;
use std::{
    collections::HashSet,
    io::{self, Read, Write},
    process::ExitCode,
    sync::mpsc,
    time::Duration,
};

const LIMIT: usize = 262_144;
const INVALID: Failure = Failure("invalid_request");
const DENIED: Failure = Failure("access_denied");
const STORAGE: Failure = Failure("storage_unavailable");
const FULL: Failure = Failure("limit");
#[derive(Debug, Clone, Copy)]
struct Failure(&'static str);
type Result<T> = std::result::Result<T, Failure>;

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        match error {
            Error::Denied => DENIED,
            Error::Trust => Self("trust_failed"),
            Error::Limit => FULL,
            Error::Stale => Self("stale_revision"),
            Error::Busy => Self("busy"),
            Error::Conflict => Self("id_conflict"),
            Error::StorageUnavailable | Error::Outbox => STORAGE,
            _ => Self("unavailable"),
        }
    }
}
impl From<rusqlite::Error> for Failure {
    fn from(_: rusqlite::Error) -> Self {
        STORAGE
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    id: u32,
    op: String,
    #[serde(borrow)]
    input: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    version: u32,
}

fn object<'a, T: Deserialize<'a>>(raw: &'a str) -> Result<T> {
    if !raw.trim_start().starts_with('{') {
        return Err(INVALID);
    }
    serde_json::from_str(raw).map_err(|_| INVALID)
}

fn hello(input: &str) -> Result<Value> {
    if object::<Hello>(input)?.version != 1 {
        return Err(Failure("unsupported"));
    }
    Ok(json!({"version":1, "capabilities":[
        "groups.list", "groups.info", "groups.channels.info", "groups.open", "groups.send"
    ]}))
}

fn frame(reader: &mut impl Read, first: u8) -> io::Result<Vec<u8>> {
    let mut header = [first, 0, 0, 0];
    reader.read_exact(&mut header[1..])?;
    let len = u32::from_be_bytes(header) as usize;
    if !(3..=LIMIT).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; len];
    reader.read_exact(&mut data)?;
    if data[0] != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(data)
}

fn reply(out: &mut impl Write, id: u32, result: Result<Value>) -> io::Result<()> {
    let mut data = match result {
        Ok(value) => serde_json::to_vec(&json!({"re": id, "result":value}))?,
        Err(err) => serde_json::to_vec(&json!({"re": id, "error":err.0}))?,
    };
    if data.len() >= LIMIT {
        data = serde_json::to_vec(&json!({"re":id,"error":"limit"}))?;
    }
    out.write_all(&((data.len() + 1) as u32).to_be_bytes())?;
    out.write_all(&[1])?;
    out.write_all(&data)?;
    out.flush()
}

fn run() -> io::Result<()> {
    // Include partial pipe reads, blocked output and synchronous storage in the
    // hard deadline. Between complete calls the parent may leave us idle.
    let (timer, rx) = mpsc::sync_channel::<bool>(1);
    std::thread::spawn(move || {
        let mut armed = true;
        loop {
            if armed {
                match rx.recv_timeout(Duration::from_secs(45)) {
                    Ok(next) => armed = next,
                    Err(mpsc::RecvTimeoutError::Timeout) => std::process::exit(1),
                    Err(_) => return,
                }
            } else if rx.recv().is_ok() {
                armed = true;
            } else {
                return;
            }
        }
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut reader = io::stdin().lock();
    let mut writer = io::stdout().lock();
    let mut ids = HashSet::new();
    let mut profile = None;
    while ids.len() < 65_536 {
        let mut first = [0];
        if reader.read(&mut first)? == 0 {
            break;
        }
        timer.send(true).map_err(io::Error::other)?;
        let data = frame(&mut reader, first[0])?;
        let raw = std::str::from_utf8(&data[1..]).map_err(|_| io::ErrorKind::InvalidData)?;
        let req: Request = object(raw).map_err(|_| io::ErrorKind::InvalidData)?;
        if req.id == 0 || !ids.insert(req.id) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let input = req.input.get();
        let result = match (&profile, req.op.as_str()) {
            (None, "hello") => hello(input).and_then(|response| {
                profile = Some(Profile::load()?);
                Ok(response)
            }),
            (None, _) | (Some(_), "hello") => Err(INVALID),
            (Some(p), _) => runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(30), groups::dispatch(p, &req.op, input))
                    .await
                    .unwrap_or(Err(Failure("unavailable")))
            }),
        };
        reply(&mut writer, req.id, result)?;
        if profile.is_none() {
            break;
        }
        timer.send(false).map_err(io::Error::other)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("stdio"))
        && args.next().is_none()
        && run().is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
