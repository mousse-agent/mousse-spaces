//! The phone engine drives requests and watches on a multi-threaded runtime,
//! so their futures must be `Send`. This only has to compile.
use mousse_spaces_client::{Operation, Profile};

fn sent<T: Send>(_: T) {}

#[allow(dead_code)]
fn request_and_watch_futures_are_send(profile: &mut Profile) {
    sent(profile.request(Operation::List, "{}"));
}

#[allow(dead_code)]
fn watch_future_is_send(profile: &mut Profile) {
    sent(profile.watch("{}"));
}

/// Run after the first version 2 hello: announces waiting draft jobs.
#[allow(dead_code)]
fn announce_drafts_future_is_send(profile: &mut Profile) {
    sent(profile.announce_drafts());
}

#[test]
fn compiles() {}
