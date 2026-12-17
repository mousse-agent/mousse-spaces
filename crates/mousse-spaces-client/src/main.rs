//! One trusted working directory, one ordered pipe, one live request at a time.
mod desktop;
mod paths;
#[cfg(test)]
mod tests;

use mousse_spaces_client::{Operation, Profile, CAPABILITIES, CAPABILITIES_V1, LIMIT};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use std::{
    collections::HashSet,
    io::{self, Read, Write},
    process::ExitCode,
    sync::mpsc,
    time::Duration,
};

const INVALID: &str = "invalid_request";
const STORAGE: &str = "storage_unavailable";
type Result<T> = std::result::Result<T, &'static str>;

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
    // Version 1 keeps its original list. Version 2 adds the Group edit ops.
    match object::<Hello>(input)?.version {
        1 => Ok(json!({"version":1, "capabilities":CAPABILITIES_V1})),
        2 => Ok(json!({"version":2, "capabilities":CAPABILITIES})),
        _ => Err("unsupported"),
    }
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
        Err(err) => serde_json::to_vec(&json!({"re": id, "error":err}))?,
    };
    if data.len() >= LIMIT {
        data = serde_json::to_vec(&json!({"re":id,"error":"limit"}))?;
    }
    write_frame(out, &data)
}

/// An event frame (`{"ev":...}`, no `re`). Version 2 only, always written
/// just before the reply to the request that raised it.
fn event(out: &mut impl Write, value: &Value) -> io::Result<()> {
    write_frame(out, &serde_json::to_vec(value)?)
}

fn write_frame(out: &mut impl Write, data: &[u8]) -> io::Result<()> {
    out.write_all(&((data.len() + 1) as u32).to_be_bytes())?;
    out.write_all(&[1])?;
    out.write_all(data)?;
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
    let mut profile: Option<Profile> = None;
    let mut v2 = false;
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
        let result = if let Some(p) = profile.as_mut() {
            if req.op == "hello" {
                Err(INVALID)
            } else {
                let op = serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&req.op);
                let result = match Operation::deserialize(op) {
                    // Hosted Groups need events, so their operations are version 2 only.
                    Ok(op)
                        if v2
                            || !matches!(
                                op,
                                Operation::Create
                                    | Operation::CreateStatus
                                    | Operation::PassSupply
                                    | Operation::IssuersSet
                            ) =>
                    {
                        runtime.block_on(p.request(op, input)).map_err(|e| e.code())
                    }
                    _ => Err("unsupported"),
                };
                for ev in p.take_events() {
                    if v2 {
                        event(&mut writer, &ev)?;
                    }
                }
                result
            }
        } else if req.op == "hello" {
            hello(input).and_then(|mut response| {
                let loaded = desktop::load()?;
                v2 = response["version"] == 2;
                if v2 {
                    response["capabilities"] = json!(loaded.capabilities());
                }
                profile = Some(loaded);
                if !v2 {
                    if let Some(p) = profile.as_mut() {
                        p.hide_hosted();
                    }
                }
                Ok(response)
            })
        } else {
            Err(INVALID)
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
