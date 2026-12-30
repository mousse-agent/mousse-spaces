//! `body.read` (`parts-v1`, Stage L): one page of a message's long body.
//! Request {1 channel, 2 message, 3 offset}; reply {1 offset, 2 length,
//! 3 SHA-256, 4 bytes (at most 128 KiB), 5 more}. Access is checked by the
//! store on every call.
use spaces_core::{
    wire::{self, bytes, pack, Fields, Value::*},
    Id,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(crate) fn read(
    body: &[u8],
    page: impl FnOnce(Id, Id, u64) -> Result<spaces_store::BodyBytes>,
) -> Result<Vec<u8>> {
    let mut f = Fields::decode(body)?;
    let channel = f.fixed(1)?;
    let message = f.fixed(2)?;
    let offset = match f.uint(3)? {
        n if n <= wire::MAX => n,
        _ => return Err(wire::Invalid.into()),
    };
    f.finish()?;
    let got = page(channel, message, offset)?;
    Ok(pack(vec![
        (1, Uint(got.offset)),
        (2, Uint(got.length)),
        (3, bytes(&got.sha256)),
        (4, Bytes(got.data)),
        (5, Uint(u64::from(got.more))),
    ]))
}
