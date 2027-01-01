use super::*;

fn fields(body: &[u8]) -> Fields {
    Fields::decode(body).unwrap()
}

#[test]
fn strict_targets_and_lists() {
    for list in [List::Channels, List::Members, List::Bots] {
        for after in [None, Some([1; 16])] {
            assert_eq!(
                List::parse(list.verb(), &list.request(after, 2)).unwrap(),
                (list, after, 2)
            );
        }
    }
    let request = List::Channels.request(None, 1);
    assert_eq!(request, [0xa1, 2, 1]);
    assert!(List::parse("group.roster", &request).is_err());
    assert!(List::parse("channel.list", &List::Bots.request(None, 1)).is_err());
    assert!(List::parse(
        "channel.list",
        &pack(vec![(1, bytes(&[1; 15])), (2, Uint(1))])
    )
    .is_err());
    assert!(ChannelInfo::target(&pack(vec![(1, bytes(&[1; 16])), (2, Uint(2))])).is_err());
}

#[test]
fn channel_info_binds_target_caller_and_exact_selection() {
    let info = ChannelInfo {
        summary: ChannelSummary {
            id: [1; 16],
            name: "Design".into(),
            is_general: false,
            head: 7,
            floor: 0,
            max_read: None,
            unread_replies: 3,
        },
        member_ids: vec![[2; 16], [3; 16]],
        bot_ids: vec![],
        revision: 9,
        can_manage: true,
        admins_only: false,
        muted: true,
    };
    let raw = info.encode(true);
    let decode = |channel, caller| ChannelInfo::decode(fields(&raw), channel, caller, true);
    assert!(decode([5; 16], [2; 16]).is_err());
    assert!(decode([1; 16], [4; 16]).is_err());
    let parsed = decode([1; 16], [2; 16]).unwrap();
    assert_eq!((parsed.summary.head, parsed.summary.unread_replies), (7, 3));
    assert!(parsed.can_manage && !parsed.admins_only && parsed.muted);
    let mut malformed = parsed;
    malformed.member_ids.reverse();
    assert!(ChannelInfo::decode(fields(&malformed.encode(true)), [1; 16], [2; 16], true).is_err());
}

#[test]
fn page_bounds_progress_and_response_extensions() {
    let row = |id| {
        Member {
            id: [id; 16],
            name: "Test".into(),
            role: "member".into(),
            picture: None,
        }
        .encode()
    };
    let body = |items, next| {
        fields(&pack(vec![
            (1, Array(items)),
            (2, bytes(&[next; 16])),
            (3, Uint(3)),
            (4, Uint(1)),
        ]))
    };
    let decode = |items, next| Page::<Member>::decode(body(items, next), None, 2);
    assert!(decode(vec![row(1), row(2)], 2).is_ok());
    assert!(decode(vec![row(1), row(2)], 1).is_err());
    assert!(decode(vec![row(2), row(1)], 1).is_err());
    assert!(decode(vec![row(1), row(1)], 1).is_err());
    assert!(decode(vec![row(1), row(2), row(3)], 3).is_err());
    assert!(decode(vec![], 1).is_err());
    // A short page still ends at its cursor (a server fills to its frame).
    assert!(decode(vec![row(1)], 1).is_ok());
    assert!(decode(vec![row(1)], 2).is_err());
    let max_look = format!(
        "v1|{}|{}|{}|{}|{}",
        "a".repeat(12),
        "b".repeat(12),
        "c".repeat(12),
        "d".repeat(12),
        "e".repeat(9)
    );
    assert_eq!(max_look.len(), crate::BOT_LOOK_MAX);
    assert!(crate::valid_bot_look(&max_look));
    assert!(!crate::valid_bot_look(
        "v1|coral|none|mouse|pill|black|extra"
    ));
    assert!(!crate::valid_bot_look("v2|coral|none|mouse|pill|black"));
    assert!(!crate::valid_bot_look("v1|Coral|none|mouse|pill|black"));
    let page = Page {
        items: (0..PAGE_LIMIT)
            .map(|i| Bot {
                id: [i as u8; 16],
                name: "🦀".repeat(120),
                owner_member_id: [5; 16],
                online: false,
                look: Some(max_look.clone()),
                inactive: i % 2 == 1,
                personal: false,
            })
            .collect(),
        next: None,
        revision: 1,
    };
    let raw = page.encode();
    assert!(raw.len() + 128 < super::super::CONTROL);
    let decoded = Page::<Bot>::decode(fields(&raw), None, PAGE_LIMIT).unwrap();
    assert_eq!(decoded.items.len(), PAGE_LIMIT as usize);
    assert_eq!(decoded.items[0].look.as_deref(), Some(max_look.as_str()));
    assert!(!decoded.items[0].inactive);
    assert!(decoded.items[1].inactive);
    // Active bots omit field 6 entirely so older strict decoders see unchanged bytes.
    let active_raw = mousse_net_core::cbor::encode(
        &Bot {
            id: [1; 16],
            name: "Bot".into(),
            owner_member_id: [5; 16],
            online: false,
            look: None,
            inactive: false,
            personal: false,
        }
        .encode(),
    );
    assert!(Fields::decode(&active_raw).unwrap().optional(6).is_none());
    // Invalid look on the wire is rejected.
    let bad_bot = pack(vec![
        (1, bytes(&[1; 16])),
        (2, Text("Bot".into())),
        (3, bytes(&[5; 16])),
        (4, Uint(0)),
        (5, Text("not-a-look".into())),
    ]);
    assert!(Bot::decode(fields(&bad_bot)).is_err());
    // Inactive bots cannot claim to be online or carry invalid field 6 values.
    let bad_inactive_online = pack(vec![
        (1, bytes(&[1; 16])),
        (2, Text("Bot".into())),
        (3, bytes(&[5; 16])),
        (4, Uint(1)),
        (6, Uint(1)),
    ]);
    assert!(Bot::decode(fields(&bad_inactive_online)).is_err());
    let bad_inactive_val = pack(vec![
        (1, bytes(&[1; 16])),
        (2, Text("Bot".into())),
        (3, bytes(&[5; 16])),
        (4, Uint(0)),
        (6, Uint(2)),
    ]);
    assert!(Bot::decode(fields(&bad_inactive_val)).is_err());
}

#[test]
fn a_roster_bot_reads_kind_only_as_one() {
    let bot = Bot {
        id: [1; 16],
        name: "Mine".into(),
        owner_member_id: [2; 16],
        online: false,
        look: None,
        inactive: false,
        personal: true,
    };
    let Map(items) = bot.encode() else { panic!() };
    let encoded = pack(items.clone());
    assert!(Bot::decode(fields(&encoded)).unwrap().personal);
    for bad in [Uint(0), Uint(2), Text("1".into())] {
        let mut items = items.clone();
        items.retain(|(k, _)| *k != 7);
        items.push((7, bad));
        assert!(Bot::decode(fields(&pack(items))).is_err());
    }
}

#[test]
fn names_past_the_old_writer_limit_read_in_every_list() {
    let long = "n".repeat(crate::MAX_LABEL_CHARS + 1);
    assert!(crate::label(&long).is_err());
    let channel = |name: &str| ChannelSummary {
        id: [1; 16],
        name: name.into(),
        is_general: false,
        head: 0,
        floor: 0,
        max_read: None,
        unread_replies: 0,
    };
    let member = |name: &str| Member {
        id: [1; 16],
        name: name.into(),
        role: "member".into(),
        picture: None,
    };
    let bot = |name: &str| Bot {
        id: [1; 16],
        name: name.into(),
        owner_member_id: [5; 16],
        online: false,
        look: None,
        inactive: false,
        personal: false,
    };
    let row = |v: Value| Fields::from_value(v).unwrap();
    assert_eq!(
        ChannelSummary::decode(row(channel(&long).encode())).unwrap(),
        channel(&long)
    );
    assert_eq!(
        Member::decode(row(member(&long).encode())).unwrap(),
        member(&long)
    );
    assert_eq!(Bot::decode(row(bot(&long).encode())).unwrap(), bot(&long));
    let over = "n".repeat(crate::MAX_LABEL_BYTES + 1);
    for bad in ["", "a\nb", " padded", over.as_str()] {
        assert!(ChannelSummary::decode(row(channel(bad).encode())).is_err());
        assert!(Member::decode(row(member(bad).encode())).is_err());
        assert!(Bot::decode(row(bot(bad).encode())).is_err());
    }
}

/// Rows with the longest names fill a page only as far as its budget, and
/// the short page reads back with its cursor at its last row.
#[test]
fn a_page_of_long_names_fits_its_frame_and_ends_at_its_cursor() {
    let widest = "\u{1f980}".repeat(crate::MAX_LABEL_BYTES / 4);
    let budget = super::super::CONTROL - 1024;
    let mut page = Page {
        items: (0..PAGE_LIMIT as u8)
            .map(|i| ChannelSummary {
                id: [i + 1; 16],
                name: format!("{}{}", i, &widest[4..]),
                is_general: false,
                head: u64::MAX >> 1,
                floor: 1,
                max_read: Some(1),
                unread_replies: 1,
            })
            .collect(),
        next: None,
        revision: 1,
    };
    page.fit(budget);
    let kept = page.items.len();
    assert!((1..PAGE_LIMIT as usize).contains(&kept), "{kept}");
    assert_eq!(page.next, Some([kept as u8; 16]));
    let raw = page.encode();
    assert!(raw.len() <= budget, "{}", raw.len());
    let read = Page::<ChannelSummary>::decode(fields(&raw), None, PAGE_LIMIT).unwrap();
    assert_eq!(read.items.len(), kept);
    assert_eq!(read.next, Some([kept as u8; 16]));
    // A page that fits is left whole, with its own cursor.
    let mut short = Page {
        items: vec![Member {
            id: [1; 16],
            name: "Mina".into(),
            role: "owner".into(),
            picture: None,
        }],
        next: Some([1; 16]),
        revision: 1,
    };
    short.fit(budget);
    assert_eq!((short.items.len(), short.next), (1, Some([1; 16])));
    // One row always stays, even over the budget.
    let mut one = Page {
        items: vec![short.items[0].clone(), short.items[0].clone()],
        next: None,
        revision: 1,
    };
    one.fit(1);
    assert_eq!(one.items.len(), 1);
}
