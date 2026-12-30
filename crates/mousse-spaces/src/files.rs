//! File frames of Group channel messages (`files-v1`), on any authenticated
//! member connection (D4); a bot socket takes only `file.read`.
//!
//! | frame | body | `ok` body |
//! |---|---|---|
//! | `file.begin` | 1 channel, 2 name, 3 MIME type, 4 size, 5 SHA-256 | 1 upload, 2 offset, 3 complete |
//! | `file.part` | 1 upload, 2 offset, 3 bytes (at most `files::CHUNK`) | 1 upload, 2 offset, 3 complete |
//! | `file.read` | 1 channel, 2 message, 3 index, 4 offset | 1 offset, 2 size, 3 SHA-256, 4 bytes, 5 more |
//!
//! Errors carry no path or name: `invalid_request` (also any file frame
//! before `files-v1` is negotiated), `access_denied`, `gone` or
//! `storage_unavailable`. No quota or count refuses a file.
//!
//! Backpressure, not a window (D4): a connection reads its next frame only
//! after answering the last, and each `file.part` reply names the bytes
//! stored, so a client keeps as many parts in flight as it likes.
use spaces_core::{
    wire::{self, bytes, count, files::CHUNK, pack, Fields, Value::*},
    Id,
};
use spaces_store::{FileBytes, RemoteSession, Upload};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Whether this server offers `files-v1`: only once the store can raise a
/// Group file to the format floor that keeps older builds out of it
/// ([`spaces_store::files_floor_available`]).
pub(crate) fn offered() -> bool {
    offered_with(spaces_store::files_floor_available())
}

fn offered_with(floor: bool) -> bool {
    floor
}

fn upload_body(up: Upload) -> Vec<u8> {
    pack(vec![
        (1, bytes(&up.id)),
        (2, Uint(up.offset)),
        (3, Uint(u64::from(up.complete))),
    ])
}

/// A `file.read`, answered by `serve` with the caller's own session.
pub(crate) fn read(
    body: &[u8],
    serve: impl FnOnce(Id, Id, u64, u64) -> Result<FileBytes>,
) -> Result<Vec<u8>> {
    let mut f = Fields::decode(body)?;
    let channel = f.fixed(1)?;
    let message = f.fixed(2)?;
    let index = count(&mut f, 3)?;
    let offset = count(&mut f, 4)?;
    f.finish()?;
    let out = serve(channel, message, index, offset)?;
    Ok(pack(vec![
        (1, Uint(out.offset)),
        (2, Uint(out.size)),
        (3, bytes(&out.sha256)),
        (4, Bytes(out.data)),
        (5, Uint(u64::from(out.more))),
    ]))
}

pub(crate) fn respond(
    session: &RemoteSession<'_>,
    kind: &str,
    body: &[u8],
    now: u64,
) -> Result<Vec<u8>> {
    Ok(match kind {
        "file.begin" => {
            let mut f = Fields::decode(body)?;
            let channel = f.fixed(1)?;
            let name = f.text(2)?;
            let r#type = f.text(3)?;
            let size = count(&mut f, 4)?;
            let sha256 = f.fixed(5)?;
            f.finish()?;
            upload_body(session.file_begin(channel, &name, &r#type, size, sha256, now)?)
        }
        "file.part" => {
            let mut f = Fields::decode(body)?;
            let upload = f.fixed(1)?;
            let offset = count(&mut f, 2)?;
            let data = f.bytes(3)?;
            f.finish()?;
            wire::ensure(!data.is_empty() && data.len() <= CHUNK)?;
            upload_body(session.file_part(upload, offset, &data, now)?)
        }
        "file.read" => read(body, |c, m, i, o| Ok(session.file_read(c, m, i, o, now)?))?,
        _ => return Err(wire::Invalid.into()),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn without_the_format_floor_files_are_not_offered() {
        assert!(!super::offered_with(false));
        assert!(super::offered_with(true));
        // Tests build with `files-unfloored`, so the file tests still run.
        assert!(super::offered());
    }
}
