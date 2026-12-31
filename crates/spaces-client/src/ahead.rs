//! Reads that do not depend on each other's answers, sent together: they take
//! one round trip instead of one each.
use crate::{Client, Result, SpaceSigner};
use spaces_core::{
    wire::{
        directory::{ChannelInfo, ChannelRoster, List},
        owner::Load,
        pack, private as wp,
        roles::{RightRead, RolePage, ROLE_PAGE},
    },
    Id,
};

/// What one of the client's reads asks first.
#[derive(Clone, Copy)]
pub enum Ahead {
    /// [`Client::group_info`], [`Client::genesis_status`] or
    /// [`Client::owner_term`]: once for each of them that follows.
    Group,
    /// [`Client::group_directory`].
    Directory,
    /// [`Client::channel_info`].
    Channel(Id),
    /// [`Client::roles`].
    Roles,
    /// [`Client::answer_right`].
    Right(Id),
    /// [`Client::private_list`] of a channel.
    Private(Id),
    /// [`Client::own_seal_devices`] in a channel, then [`Client::owner_page`]
    /// of a stream.
    OwnStream(Id, Id),
}

impl<K: SpaceSigner + ?Sized> Client<'_, K> {
    /// Send what these reads ask first, together. Then call each of them, in
    /// this order and with nothing else between: it finds its answers and
    /// checks them as always. Each is a request of its own, for which the
    /// server checks access. One refused answer ends the connection, so none
    /// after it counts. One of another version throws away those after it.
    pub async fn read_ahead(&mut self, reads: &[Ahead]) {
        let mut questions = Vec::new();
        for read in reads {
            match read {
                Ahead::Group => questions.push(("group.info", pack(vec![]))),
                Ahead::Directory => {
                    questions.push(("group.info", pack(vec![])));
                    for list in [List::Channels, List::Members, List::Bots] {
                        let body = list.request(None, self.page_limit(list));
                        questions.push((list.verb(), body));
                    }
                }
                Ahead::Channel(id) => {
                    let large = self.transport.large_rosters;
                    questions.push(("channel.info", ChannelInfo::request(*id, !large)));
                    for list in [List::Members, List::Bots] {
                        if large {
                            let body = ChannelRoster::request(*id, list, None);
                            questions.push(("channel.roster", body));
                        }
                    }
                }
                Ahead::Roles if self.transport.server_role_pages => {
                    questions.push(("role.list", RolePage::request(None, ROLE_PAGE)));
                }
                Ahead::Roles if self.transport.server_roles => {
                    questions.push(("role.list", pack(vec![])));
                }
                Ahead::Right(bot) if self.transport.server_roles => {
                    questions.push(("right.read", RightRead::request(*bot)));
                }
                Ahead::Private(channel) if self.transport.server_private => {
                    let channel = *channel;
                    questions.push(("private.list", wp::List { channel }.encode()));
                }
                Ahead::OwnStream(place, stream) if self.transport.server_private_pages => {
                    let (members, place) = (vec![self.member], *place);
                    let devices = wp::DevicesPage {
                        request: wp::Devices { members, place },
                        after: None,
                        limit: wp::DEVICE_PAGE,
                    };
                    questions.push(("private.devices", devices.encode()));
                    let (owner, stream, after) = (self.member, *stream, 0);
                    let load = Load {
                        owner,
                        stream,
                        after,
                    };
                    questions.push(("owner.load", load.encode()));
                }
                // This server does not have it, or not as the read asks for it.
                Ahead::Roles | Ahead::Right(_) | Ahead::Private(_) | Ahead::OwnStream(..) => {}
            }
        }
        self.transport.ask_ahead(questions).await;
    }

    /// Read past what was sent ahead and is not needed after all, so that the
    /// connection can be kept.
    pub async fn skip_ahead(&mut self) -> Result<()> {
        self.transport.hear_ahead().await
    }
}
