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
}
