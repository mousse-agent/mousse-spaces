//! `groups.audience`: who can read one channel, as the server enforces it now.
//!
//! Read from one Group revision: the channel's members, and the owner of each
//! active bot in it, because the bot's runner is a device of its owner. Nobody
//! else is named: the Group owner is not a reader of a channel they are not in.

use super::{connect, Channel};
use crate::{object, profile::fixed, profile::Profile, Result, INVALID};
use serde_json::{json, Value};
use spaces_client::{Ahead, ChannelInfo, Client, Error, GroupDirectory};
use spaces_core::Id;
use std::collections::BTreeMap;

pub(super) async fn audience(profile: &mut Profile, input: &str) -> Result<Value> {
    let req: Channel = object(input)?;
    let channel: Id = fixed(&req.channel_id)?;
    let mut client = connect(&profile.groups, &req.group_id).await?;
    // The channel is read on the session that read the directory, so a change
    // between the two is `Stale`. Try once more, then report it.
    let (directory, info) = match read(&mut client, channel).await {
        Err(Error::Stale) => read(&mut client, channel).await?,
        other => other?,
    };
    shape(&req.group_id, &req.channel_id, &directory, &info)
}

async fn read(
    client: &mut Client<'_, crate::profile::Binding>,
    channel: Id,
) -> spaces_client::Result<(GroupDirectory, ChannelInfo)> {
    client
        .read_ahead(&[Ahead::Directory, Ahead::Channel(channel)])
        .await;
    let directory = client.group_directory().await?;
    let info = client.channel_info(channel).await?;
    Ok((directory, info))
}

/// The reply, or `invalid` when the channel names somebody the directory of
/// the same revision does not.
fn shape(group: &str, channel: &str, d: &GroupDirectory, info: &ChannelInfo) -> Result<Value> {
    if info.revision != d.settings.revision {
        return Err(INVALID);
    }
    // Member ID -> reasons, ordered by ID so the reply is stable.
    let mut readers: BTreeMap<Id, Vec<&str>> = BTreeMap::new();
    for id in &info.member_ids {
        readers.entry(*id).or_default().push("member");
    }
    let mut bots = Vec::with_capacity(info.bot_ids.len());
    for id in &info.bot_ids {
        let bot = d.bots.iter().find(|b| b.id == *id).ok_or(INVALID)?;
        // A bot listed in the channel is active, so its runner reads it.
        if bot.inactive {
            return Err(INVALID);
        }
        let why = readers.entry(bot.owner_member_id).or_default();
        if !why.contains(&"botOwner") {
            why.push("botOwner");
        }
        bots.push(json!({"botId":hex::encode(bot.id),"name":bot.name,
            "ownerMemberId":hex::encode(bot.owner_member_id)}));
    }
    let readers = readers
        .into_iter()
        .map(|(id, because)| {
            let m = d.members.iter().find(|m| m.id == id).ok_or(INVALID)?;
            Ok(json!({"memberId":hex::encode(id),"name":m.name,"role":m.role,"because":because}))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "groupId":group,"channelId":channel,"revision":info.revision.to_string(),
        "open":info.summary.is_general,"readers":readers,"bots":bots
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use spaces_client::{Bot, ChannelSummary, GroupInfo, Member};

    fn member(n: u8, role: &str) -> Member {
        Member {
            id: [n; 16],
            name: format!("m{n}"),
            role: role.into(),
            picture: None,
        }
    }

    fn bot(n: u8, owner: u8, inactive: bool) -> Bot {
        Bot {
            id: [n; 16],
            name: format!("b{n}"),
            owner_member_id: [owner; 16],
            online: true,
            look: None,
            inactive,
            personal: false,
        }
    }

    fn directory(revision: u64, bots: Vec<Bot>) -> GroupDirectory {
        let settings = GroupInfo {
            name: "Atlas".into(),
            revision,
            retention_days: 0,
            members_can_add_channels: true,
            members_can_invite: false,
        };
        GroupDirectory {
            group_id: [9; 16],
            my_member_id: [1; 16],
            role: "owner".into(),
            settings,
            channels: vec![],
            members: vec![member(1, "owner"), member(2, "member"), member(3, "admin")],
            bots,
        }
    }

    fn channel(general: bool, revision: u64, members: &[u8], bots: &[u8]) -> ChannelInfo {
        ChannelInfo {
            summary: ChannelSummary {
                id: [7; 16],
                name: "plans".into(),
                is_general: general,
                head: 0,
                floor: 0,
                max_read: None,
                unread_replies: 0,
            },
            member_ids: members.iter().map(|n| [*n; 16]).collect(),
            bot_ids: bots.iter().map(|n| [*n; 16]).collect(),
            revision,
            can_manage: false,
            admins_only: false,
            muted: false,
        }
    }

    fn reasons(v: &Value) -> Vec<(String, Value)> {
        v["readers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["name"].as_str().unwrap().to_owned(), r["because"].clone()))
            .collect()
    }

    #[test]
    fn private_channel_names_members_and_bot_owners_only() {
        // m3 owns a bot in the channel but is not a member; m1, the Group
        // owner, is in neither list and is not named.
        let d = directory(5, vec![bot(20, 3, false), bot(21, 1, false)]);
        let v = shape("g", "c", &d, &channel(false, 5, &[2], &[20])).unwrap();
        assert_eq!(v["open"], false);
        assert_eq!(v["revision"], "5");
        assert_eq!(
            reasons(&v),
            vec![
                ("m2".into(), json!(["member"])),
                ("m3".into(), json!(["botOwner"]))
            ]
        );
        assert_eq!(
            v["bots"],
            json!([{"botId":hex::encode([20u8;16]),"name":"b20",
            "ownerMemberId":hex::encode([3u8;16])}])
        );
    }

    #[test]
    fn a_member_who_owns_a_bot_is_named_once_with_both_reasons() {
        let d = directory(1, vec![bot(20, 2, false), bot(21, 2, false)]);
        let v = shape("g", "c", &d, &channel(false, 1, &[1, 2], &[20, 21])).unwrap();
        assert_eq!(
            reasons(&v),
            vec![
                ("m1".into(), json!(["member"])),
                ("m2".into(), json!(["member", "botOwner"]))
            ]
        );
    }

    #[test]
    fn general_is_open() {
        let d = directory(2, vec![]);
        let v = shape("g", "c", &d, &channel(true, 2, &[1, 2, 3], &[])).unwrap();
        assert_eq!(v["open"], true);
        assert_eq!(reasons(&v).len(), 3);
    }

    #[test]
    fn mismatched_or_unknown_state_is_refused() {
        let d = directory(4, vec![bot(20, 3, true)]);
        // Read at different revisions.
        assert_eq!(
            shape("g", "c", &d, &channel(false, 5, &[2], &[])),
            Err(INVALID)
        );
        // A member the directory does not have.
        assert_eq!(
            shape("g", "c", &d, &channel(false, 4, &[8], &[])),
            Err(INVALID)
        );
        // A bot the directory does not have, or one that cannot run.
        assert_eq!(
            shape("g", "c", &d, &channel(false, 4, &[2], &[30])),
            Err(INVALID)
        );
        assert_eq!(
            shape("g", "c", &d, &channel(false, 4, &[2], &[20])),
            Err(INVALID)
        );
    }
}
