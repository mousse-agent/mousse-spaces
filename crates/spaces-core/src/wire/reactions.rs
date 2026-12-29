//! Emoji reactions on Group channel messages (`reactions-v1`).
//!
//! Reactions are kept by the server, like read marks, and are not signed by
//! the reacting person (owner decision D1 in `docs/groups-files-reactions.md`).
//!
//! Frames:
//! - `reactions` {1: channel, 2: [message IDs]} answers
//!   {1: [{1: message ID, 2: version, 3: [{1: emoji, 2: [member IDs]}]}]}.
//!   A message that is gone or no longer readable is left out.
//! - `react` {1: channel, 2: message ID, 3: emoji or nil} answers one such
//!   message entry, or `gone`.
//! - Live event {1: "reaction", 2: channel, 3: message ID, 4: version}, only
//!   to connections that declared the feature.

/// Declared in `hello` field 3 by clients that read the `reaction` live
/// event, and echoed in `challenge` field 2 by servers that keep reactions
/// and serve `reactions` and `react`.
pub const FEATURE_REACTIONS: &str = "reactions-v1";
/// Live event kind (field 1) of a changed reaction.
pub const EVENT: &str = "reaction";
/// Message IDs in one `reactions` read.
pub const MAX_IDS: usize = 64;
/// Bytes of UTF-8 in one emoji.
pub const MAX_EMOJI_BYTES: usize = 32;

use super::{bytes, count, ensure, pack, text, Fields, Invalid, Result, Value};
use crate::Id;
use std::collections::BTreeSet;
use Value::*;

/// `reactions`: 1 channel, 2 message IDs (1 to [`MAX_IDS`], no duplicates,
/// answered in the order asked).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read {
    pub channel: Id,
    pub messages: Vec<Id>,
}

impl Read {
    pub fn encode(&self) -> Vec<u8> {
        let ids = self.messages.iter().map(|m| bytes(m)).collect();
        pack(vec![(1, bytes(&self.channel)), (2, Array(ids))])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let channel = f.fixed(1)?;
        let messages = distinct_ids(f.array(2)?, MAX_IDS)?;
        ensure(!messages.is_empty())?;
        f.finish()?;
        Ok(Self { channel, messages })
    }
}

/// `react`: 1 channel, 2 message ID, 3 emoji (absent to remove).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct React {
    pub channel: Id,
    pub message: Id,
    pub emoji: Option<String>,
}

impl React {
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![(1, bytes(&self.channel)), (2, bytes(&self.message))];
        if let Some(emoji) = &self.emoji {
            fields.push((3, text(emoji)));
        }
        pack(fields)
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let channel = f.fixed(1)?;
        let message = f.fixed(2)?;
        let emoji = match f.optional(3) {
            None => None,
            Some(Text(emoji)) if valid_emoji(&emoji) => Some(emoji),
            Some(_) => return Err(Invalid),
        };
        f.finish()?;
        Ok(Self {
            channel,
            message,
            emoji,
        })
    }
}

/// One message's reactions: 1 message ID, 2 version, 3 [{1 emoji, 2 member
/// IDs}], emojis in order of first reaction and people in order of reaction.
/// No emoji has nobody, and nobody appears twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub message: Id,
    pub version: u64,
    pub reactions: Vec<(String, Vec<Id>)>,
}

impl Entry {
    pub fn value(&self) -> Value {
        let reactions = self
            .reactions
            .iter()
            .map(|(emoji, members)| {
                let members = members.iter().map(|m| bytes(m)).collect();
                Map(vec![(1, text(emoji)), (2, Array(members))])
            })
            .collect();
        Map(vec![
            (1, bytes(&self.message)),
            (2, Uint(self.version)),
            (3, Array(reactions)),
        ])
    }

    pub fn encode(&self) -> Vec<u8> {
        mousse_net_core::cbor::encode(&self.value())
    }

    pub fn from_value(value: Value) -> Result<Self> {
        Self::decode(Fields::from_value(value)?)
    }

    /// The `react` reply.
    pub fn decode(mut f: Fields) -> Result<Self> {
        let message = f.fixed(1)?;
        let version = count(&mut f, 2)?;
        let mut seen = BTreeSet::new();
        let mut emojis = BTreeSet::new();
        let mut reactions = Vec::new();
        for item in f.array(3)? {
            let mut r = Fields::from_value(item)?;
            let emoji = r.text(1)?;
            ensure(valid_emoji(&emoji) && emojis.insert(emoji.clone()))?;
            let members = distinct_ids(r.array(2)?, usize::MAX)?;
            ensure(!members.is_empty() && members.iter().all(|m| seen.insert(*m)))?;
            r.finish()?;
            reactions.push((emoji, members));
        }
        // Reactions only exist on a message whose version moved.
        ensure(version > 0 || reactions.is_empty())?;
        f.finish()?;
        Ok(Self {
            message,
            version,
            reactions,
        })
    }
}

/// The `reactions` reply: 1 [entries], a subset of the asked IDs in the
/// order asked.
pub fn encode_entries(entries: &[Entry]) -> Vec<u8> {
    pack(vec![(1, Array(entries.iter().map(Entry::value).collect()))])
}

pub fn decode_entries(mut f: Fields) -> Result<Vec<Entry>> {
    let entries = f
        .array(1)?
        .into_iter()
        .map(Entry::from_value)
        .collect::<Result<Vec<_>>>()?;
    ensure(entries.len() <= MAX_IDS)?;
    f.finish()?;
    Ok(entries)
}

/// Live event {1: "reaction", 2: channel, 3: message ID, 4: version}. It
/// carries no emoji or people: the client reads `reactions`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub channel: Id,
    pub message: Id,
    pub version: u64,
}

impl Event {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, text(EVENT)),
            (2, bytes(&self.channel)),
            (3, bytes(&self.message)),
            (4, Uint(self.version)),
        ])
    }

    /// The fields after the kind (field 1), which the caller already read.
    pub fn decode(mut f: Fields) -> Result<Self> {
        let event = Self {
            channel: f.fixed(2)?,
            message: f.fixed(3)?,
            version: count(&mut f, 4)?,
        };
        ensure(event.version > 0)?;
        f.finish()?;
        Ok(event)
    }
}

fn distinct_ids(values: Vec<Value>, limit: usize) -> Result<Vec<Id>> {
    ensure(values.len() <= limit)?;
    let mut seen = BTreeSet::new();
    let mut ids = Vec::with_capacity(values.len());
    for value in values {
        let Bytes(raw) = value else {
            return Err(Invalid);
        };
        let id: Id = raw.try_into().map_err(|_| Invalid)?;
        ensure(seen.insert(id))?;
        ids.push(id);
    }
    Ok(ids)
}

const ZWJ: char = '\u{200D}';

fn regional(c: char) -> bool {
    ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)
}

/// Characters that extend the one before them: variation selectors, skin
/// tones, the keycap mark, emoji tag characters and combining diacritics.
fn extends(c: char) -> bool {
    matches!(c,
        '\u{FE00}'..='\u{FE0F}'
        | '\u{1F3FB}'..='\u{1F3FF}'
        | '\u{20E3}'
        | '\u{E0020}'..='\u{E007F}'
        | '\u{0300}'..='\u{036F}')
}

/// Invisible format characters that may never stand in an emoji. The joiner
/// is allowed only between two parts.
fn format(c: char) -> bool {
    matches!(c,
        '\u{00AD}'
        | '\u{200B}'..='\u{200F}'
        | '\u{2028}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}')
        && c != ZWJ
}

/// Whether `emoji` is one reaction: 1 to 32 bytes of UTF-8, one extended
/// grapheme cluster, with no ASCII letters, digits, spaces or control
/// characters.
///
/// No grapheme segmentation crate is in the build, so this is a small,
/// conservative check rather than full UAX #29: a regional indicator pair,
/// or parts joined by U+200D where each part is one character followed only
/// by variation selectors, skin tones, the keycap mark, tag characters or
/// combining diacritics. It may refuse some rare single clusters (Hangul
/// jamo sequences, Indic conjuncts); it never accepts two.
pub fn valid_emoji(emoji: &str) -> bool {
    if emoji.is_empty() || emoji.len() > MAX_EMOJI_BYTES {
        return false;
    }
    if emoji
        .chars()
        .any(|c| c.is_ascii_alphanumeric() || c.is_whitespace() || c.is_control() || format(c))
    {
        return false;
    }
    let chars: Vec<char> = emoji.chars().collect();
    if chars.iter().any(|&c| regional(c)) {
        return chars.len() == 2 && chars.iter().all(|&c| regional(c));
    }
    let mut part_open = false;
    for c in chars {
        if !part_open {
            if c == ZWJ || extends(c) {
                return false;
            }
            part_open = true;
        } else if c == ZWJ {
            part_open = false;
        } else if !extends(c) {
            // A second character with no joiner starts a second cluster.
            return false;
        }
    }
    part_open
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_cluster_is_accepted() {
        for ok in [
            "👍",
            "👍🏽",
            "❤️",
            "👩‍👩‍👧‍👦",
            "🧑🏽‍💻",
            "🇫🇷",
            "🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
            "中",
            "#\u{FE0F}\u{20E3}",
            "\u{00E9}",
        ] {
            assert!(valid_emoji(ok), "{ok:?}");
        }
    }

    #[test]
    fn anything_else_is_refused() {
        let long = "👩‍👩‍👧‍👦👩‍👩‍👧‍👦";
        for bad in [
            "",
            "a",
            "1",
            " ",
            "👍 ",
            "👍👍",
            "🇫🇷🇩🇪",
            "🇫",
            "\u{200D}👍",
            "👍\u{200D}",
            "\u{FE0F}",
            "\u{0301}",
            "\u{200B}",
            "\u{202E}👍",
            "\n",
            "+1",
            long,
            "👍a",
        ] {
            assert!(!valid_emoji(bad), "{bad:?}");
        }
        // Over 32 bytes even as one joined sequence.
        let joined = ["👩"; 8].join("\u{200D}");
        assert!(joined.len() > MAX_EMOJI_BYTES);
        assert!(!valid_emoji(&joined));
    }

    #[test]
    fn frames_round_trip_and_refuse_what_the_contract_does_not_allow() {
        let read = Read {
            channel: [1; 16],
            messages: vec![[3; 16], [2; 16]],
        };
        assert_eq!(Read::decode(&read.encode()).unwrap(), read);
        let dup = Read {
            channel: [1; 16],
            messages: vec![[2; 16], [2; 16]],
        };
        assert!(Read::decode(&dup.encode()).is_err());
        let empty = Read {
            channel: [1; 16],
            messages: vec![],
        };
        assert!(Read::decode(&empty.encode()).is_err());
        let many = Read {
            channel: [1; 16],
            messages: (0..=MAX_IDS as u8).map(|n| [n; 16]).collect(),
        };
        assert!(Read::decode(&many.encode()).is_err());

        for emoji in [Some("👍".to_string()), None] {
            let react = React {
                channel: [1; 16],
                message: [2; 16],
                emoji,
            };
            assert_eq!(React::decode(&react.encode()).unwrap(), react);
        }
        let bad = React {
            channel: [1; 16],
            message: [2; 16],
            emoji: Some("ok".into()),
        };
        assert!(React::decode(&bad.encode()).is_err());

        let entry = Entry {
            message: [2; 16],
            version: 3,
            reactions: vec![
                ("👍".into(), vec![[9; 16], [8; 16]]),
                ("🎉".into(), vec![[7; 16]]),
            ],
        };
        let none = Entry {
            message: [4; 16],
            version: 0,
            reactions: vec![],
        };
        let body = encode_entries(&[entry.clone(), none.clone()]);
        let fields = |raw: &[u8]| Fields::decode(raw).unwrap();
        assert_eq!(
            decode_entries(fields(&body)).unwrap(),
            vec![entry.clone(), none]
        );
        assert_eq!(Entry::decode(fields(&entry.encode())).unwrap(), entry);
        // A person under two emojis, an emoji with nobody, or reactions at
        // version 0 are refused.
        let mut twice = entry.clone();
        twice.reactions[1].1.push([9; 16]);
        assert!(Entry::decode(fields(&twice.encode())).is_err());
        let mut nobody = entry.clone();
        nobody.reactions[1].1.clear();
        assert!(Entry::decode(fields(&nobody.encode())).is_err());
        let mut unversioned = entry;
        unversioned.version = 0;
        assert!(Entry::decode(fields(&unversioned.encode())).is_err());

        let event = Event {
            channel: [1; 16],
            message: [2; 16],
            version: 8,
        };
        let mut f = Fields::decode(&event.encode()).unwrap();
        assert_eq!(f.text(1).unwrap(), EVENT);
        assert_eq!(Event::decode(f).unwrap(), event);
    }
}
