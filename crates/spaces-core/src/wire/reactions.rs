//! Emoji reactions on Group channel messages (`reactions-v1`).
//!
//! Reactions are kept by the server, like read marks, and are not signed by
//! the reacting person (owner decision D1 in `docs/groups-files-reactions.md`).
//!
//! Frames:
//! - `react` {1: channel, 2: message ID, 3: emoji, 4: on or off} answers what
//!   became of it like a change does ([`super::messages::Outcome`]).
//!
//! A message says who reacted ([`super::messages::Current`]).

/// Bytes of UTF-8 in one emoji.
pub const MAX_EMOJI_BYTES: usize = 32;

use super::{bytes, ensure, flag, pack, text, Fields, Result, Value::*};
use crate::Id;

/// `react`: 1 channel, 2 message ID, 3 one emoji and 4 whether it is on. The
/// person's other emojis stay as they are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct React {
    pub channel: Id,
    pub message: Id,
    pub emoji: String,
    pub on: bool,
}

impl React {
    pub fn encode(&self) -> Vec<u8> {
        pack(vec![
            (1, bytes(&self.channel)),
            (2, bytes(&self.message)),
            (3, text(&self.emoji)),
            (4, Uint(self.on.into())),
        ])
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut f = Fields::decode(body)?;
        let react = Self {
            channel: f.fixed(1)?,
            message: f.fixed(2)?,
            emoji: f.text(3)?,
            on: flag(&mut f, 4)?,
        };
        f.finish()?;
        ensure(valid_emoji(&react.emoji))?;
        Ok(react)
    }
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
    fn a_reaction_round_trips_with_a_single_emoji_only() {
        let react = |emoji: &str, on| React {
            channel: [1; 16],
            message: [2; 16],
            emoji: emoji.into(),
            on,
        };
        for react in [react("👍", true), react("👍", false)] {
            assert_eq!(React::decode(&react.encode()).unwrap(), react);
        }
        assert!(React::decode(&react("ok", true).encode()).is_err());
    }
}
