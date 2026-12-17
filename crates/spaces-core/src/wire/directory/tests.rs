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
    assert!(ChannelInfo::target(&pack(vec![(1, bytes(&[1; 16])), (2, Uint(1))])).is_err());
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
        },
        member_ids: vec![[2; 16], [3; 16]],
        bot_ids: vec![],
        revision: 9,
        can_manage: true,
        admins_only: false,
        muted: true,
    };
    let raw = info.encode();
    let decode = |channel, caller| ChannelInfo::decode(fields(&raw), channel, caller);
    assert!(decode([5; 16], [2; 16]).is_err());
    assert!(decode([1; 16], [4; 16]).is_err());
    let parsed = decode([1; 16], [2; 16]).unwrap();
    assert_eq!(parsed.summary.head, 7);
    assert!(parsed.can_manage && !parsed.admins_only && parsed.muted);
    let mut malformed = parsed;
    malformed.member_ids.reverse();
    assert!(ChannelInfo::decode(fields(&malformed.encode()), [1; 16], [2; 16]).is_err());
}

#[test]
fn page_bounds_progress_and_response_extensions() {
    let row = |id| {
        Member {
            id: [id; 16],
            name: "Test".into(),
            role: "member".into(),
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
    let page = Page {
        items: (0..PAGE_LIMIT)
            .map(|i| Bot {
                id: [i as u8; 16],
                name: "🦀".repeat(120),
                owner_member_id: [5; 16],
                online: false,
            })
            .collect(),
        next: None,
        revision: 1,
    };
    let raw = page.encode();
    assert!(raw.len() + 128 < super::super::CONTROL);
    assert_eq!(
        Page::<Bot>::decode(fields(&raw), None, PAGE_LIMIT)
            .unwrap()
            .items
            .len(),
        PAGE_LIMIT as usize
    );
}
