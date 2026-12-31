//! Pictures of people. Each member may put one small picture of themselves
//! into a Group, and only of themselves.
//!
//! The member signs `picture.set` ([`super::Action::SetPicture`]) over the
//! picture's fingerprint. The bytes stand beside the signed command, as
//! `command` field 3, and the server takes no others. The list of members
//! names the fingerprint ([`super::directory::Member`]), and a member asks for
//! the bytes with [`READ`]: 1 member, 2 fingerprint, answered with 1 the bytes.

use super::{bytes, ensure, pack, Fields, Hash, Invalid, Result, Value, Value::*};
use crate::Id;
use sha2::{Digest, Sha256};

pub const READ: &str = "member.picture";
/// The most bytes of one picture. It fits one frame with its command.
pub const BYTES: usize = 100 * 1024;
/// The most pixels of a side.
pub const SIDE: u32 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Picture {
    /// SHA-256 of its bytes.
    pub fingerprint: Hash,
    /// The mark of the Mousse ID whose picture this is. The member's own
    /// devices alone get it: with it they keep the picture up to date, and
    /// leave one that was chosen for this Group alone.
    pub follows: Option<Hash>,
}

pub fn fingerprint(raw: &[u8]) -> Hash {
    Sha256::digest(raw).into()
}

impl Picture {
    /// Fields `at` and `at + 1` of a record that may name a picture.
    pub(super) fn fields(picture: Option<Self>, at: u64) -> Vec<(u64, Value)> {
        let Some(p) = picture else { return vec![] };
        let mut fields = vec![(at, bytes(&p.fingerprint))];
        fields.extend(p.follows.map(|mark| (at + 1, bytes(&mark))));
        fields
    }

    pub(super) fn read(f: &mut Fields, at: u64) -> Result<Option<Self>> {
        let mut hash = |n| match f.optional(n) {
            None => Ok(None),
            Some(Bytes(raw)) => Ok(Some(raw.try_into().map_err(|_| Invalid)?)),
            Some(_) => Err(Invalid),
        };
        let (fingerprint, follows) = (hash(at)?, hash(at + 1)?);
        ensure(fingerprint.is_some() || follows.is_none())?;
        Ok(fingerprint.map(|fingerprint| Self {
            fingerprint,
            follows,
        }))
    }
}

/// The [`READ`] request for one picture of `member`.
pub fn request(member: Id, fingerprint: Hash) -> Vec<u8> {
    pack(vec![(1, bytes(&member)), (2, bytes(&fingerprint))])
}

pub fn parse(body: &[u8]) -> Result<(Id, Hash)> {
    let mut f = Fields::decode(body)?;
    let asked = (f.fixed(1)?, f.fixed(2)?);
    f.finish()?;
    Ok(asked)
}

/// Whether this is a file a member may put in: one still, square WebP image of
/// at most [`SIDE`] pixels a side, and no notes with it (EXIF, XMP). Only the
/// file's own list of parts is read. Nobody decodes the image here.
pub fn takes(raw: &[u8]) -> bool {
    matches!(sides(raw), Some((w, h)) if w == h && (1..=SIDE).contains(&w))
}

/// The width and height a still WebP says it has.
fn sides(raw: &[u8]) -> Option<(u32, u32)> {
    let (head, mut rest) = raw.split_first_chunk::<12>()?;
    let whole = little(&head[4..8]) as usize == raw.len() - 8;
    if !whole || !head.starts_with(b"RIFF") || !head.ends_with(b"WEBP") {
        return None;
    }
    let (mut canvas, mut image) = (None, None);
    while !rest.is_empty() {
        let (head, after) = rest.split_first_chunk::<8>()?;
        let len = little(&head[4..]) as usize;
        // A part of odd length is followed by one empty byte.
        let part = after.get(..len)?;
        rest = after.get(len.checked_add(len % 2)?..)?;
        let once = match &head[..4] {
            // The flags say whether it moves and whether it has notes.
            b"VP8X" if part.len() == 10 && part[0] & 0b1110 == 0 => canvas
                .replace((little(&part[4..7]) + 1, little(&part[7..]) + 1))
                .is_none(),
            b"VP8 " if part.get(3..6) == Some(&[0x9d, 0x01, 0x2a]) => {
                let size = part.get(6..10)?;
                image
                    .replace((little(&size[..2]) & 0x3fff, little(&size[2..]) & 0x3fff))
                    .is_none()
            }
            b"VP8L" if part.first() == Some(&0x2f) => {
                let size = little(part.get(1..5)?);
                image
                    .replace(((size & 0x3fff) + 1, (size >> 14 & 0x3fff) + 1))
                    .is_none()
            }
            b"ICCP" | b"ALPH" => true,
            _ => false,
        };
        if !once {
            return None;
        }
    }
    image.filter(|size| canvas.is_none_or(|c| c == *size))
}

/// Up to four bytes, the lowest first.
fn little(raw: &[u8]) -> u32 {
    raw.iter().rev().fold(0, |n, b| n << 8 | u32::from(*b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOSSLESS: &str =
        "524946461e000000574542505650384c110000002f03c000000750ade215b9ff8188e87f0000";
    const PLAIN: &str = "524946462a00000057454250565038201e0000007001009d012a040004000cc0ce25\
                         a002ec01400000fe97155b4c1d42e000";
    const CLEAR: &str = "524946464e00000057454250565038580a00000010000000030000030000414c50480a\
                         000000010750c088084444ff03565038201e0000007001009d012a040004000cc0ce25\
                         a002ec01400000fe97155b4c1d42e000";
    const WIDE: &str =
        "524946461e000000574542505650384c110000002f038000000750ade215b9ff8188e87f0000";
    const NOTED: &str = "524946463a00000057454250565038580a000000080000000300000300005650384c11\
                         0000002f03c000000750ade215b9ff8188e87f000045584946010000007800";
    const MOVING: &str = "524946468400000057454250565038580a0000000200000003000003000041\
                          4e494d06000000000000000000414e4d462800000000000000000003000003000000000002\
                          5650384c0f0000002f03c000000710fd8ffe0722a2ff0100414e4d46280000000000000000\
                          000300000300000000000056\
                          50384c0f0000002f03c000000710d1fffe0722a2ff0100";

    fn file(raw: &str) -> Vec<u8> {
        hex::decode(raw).unwrap()
    }

    #[test]
    fn only_a_still_square_webp_without_notes_is_a_picture() {
        // The three ways an encoder writes a still image.
        for good in [LOSSLESS, PLAIN, CLEAR] {
            let raw = file(good);
            assert!(takes(&raw), "{good}");
            // Not one with something behind it, or cut short anywhere.
            assert!(!takes(&[&raw[..], b"more"].concat()));
            for end in 0..raw.len() {
                assert!(!takes(&raw[..end]));
                let mut cut = raw[..end].to_vec();
                if end >= 12 {
                    cut[4..8].copy_from_slice(&(end as u32 - 8).to_le_bytes());
                }
                assert!(!takes(&cut), "{good} to {end}");
            }
        }
        for bad in [WIDE, NOTED, MOVING] {
            assert!(!takes(&file(bad)), "{bad}");
        }
        assert!(!takes(b"\x89PNG\r\n\x1a\n and the rest"));
        // 256 pixels a side, and one more. The size stands in the image.
        for (side, taken) in [(256u32, true), (257, false)] {
            let mut raw = file(LOSSLESS);
            raw[21..25].copy_from_slice(&((side - 1) | (side - 1) << 14).to_le_bytes());
            assert_eq!(takes(&raw), taken, "{side}");
        }
        // A canvas that says another size than its image.
        let mut raw = file(CLEAR);
        raw[24] = 9;
        raw[27] = 9;
        assert!(!takes(&raw));
    }
}
