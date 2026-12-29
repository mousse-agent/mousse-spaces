//! Loopback integration with Plus's account test. Only the parent holds
//! the HTTP session. The embedded profile talks directly to the WSS node.
//!
//! `group_probe <dir> <action>`. Requests to Plus are `<path> <hex>` lines on
//! stdout; `invite` and `show` end with one JSON line that starts with `{`. A
//! refused operation prints `{"error":"<code>"}` and exits with status 1.
use mousse_spaces_client::{Operation, Profile};
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::PathBuf,
};

async fn post(path: &'static str, body: Vec<u8>) -> Option<(u16, Vec<u8>)> {
    println!("{path} {}", hex::encode(body));
    io::stdout().flush().unwrap();
    let mut header = [0; 6];
    io::stdin().read_exact(&mut header).unwrap();
    let status = u16::from_be_bytes(header[..2].try_into().unwrap());
    let mut answer = vec![0; u32::from_be_bytes(header[2..].try_into().unwrap()) as usize];
    io::stdin().read_exact(&mut answer).unwrap();
    Some((status, answer))
}

/// Print the result line, or the error code and exit non-zero.
fn finish(result: mousse_spaces_client::Result<Value>) {
    match result {
        Ok(value) => println!("{value}"),
        Err(error) => {
            println!("{}", json!({"error":error.code()}));
            io::stdout().flush().unwrap();
            std::process::exit(1);
        }
    }
}

/// The Group named "Team" in this profile's list.
async fn team(p: &mut Profile) -> mousse_spaces_client::Result<Value> {
    let list = p.plus_request("groups.list", "{}", post).await?;
    let groups = list["groups"].as_array().cloned().unwrap_or_default();
    Ok(groups
        .into_iter()
        .find(|g| g["name"] == "Team")
        .unwrap_or(Value::Null))
}

/// An invitation to "Team". The bridge cannot carry `groups.invite`, so the
/// `open` pass comes through `groups.info` and the invite reuses it.
async fn invite(p: &mut Profile) -> mousse_spaces_client::Result<Value> {
    let group = team(p).await?;
    let id = json!({"groupId":group["groupId"]}).to_string();
    p.plus_request("groups.info", &id, post).await?;
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 3_600_000;
    let input = json!({"groupId":group["groupId"],"opId":format!("probe-invite-{expires}"),"action":"invite.issue",
        "purpose":"member","expires":expires});
    let issued = p.request(Operation::Invite, &input.to_string()).await?;
    Ok(json!({"inviteId":issued["inviteId"],"locator":issued["locator"]}))
}

/// This profile's member state in "Team". A channel is writable unless only
/// admins post there and this member is neither owner nor admin.
async fn show(p: &mut Profile) -> mousse_spaces_client::Result<Value> {
    let group = team(p).await?;
    let id = json!({"groupId":group["groupId"]}).to_string();
    let info = p.plus_request("groups.info", &id, post).await?;
    let admin = matches!(info["role"].as_str(), Some("owner" | "admin"));
    let (mut read, mut write) = (vec![], vec![]);
    for channel in info["channels"].as_array().into_iter().flatten() {
        let input = json!({"groupId":group["groupId"],"channelId":channel["channelId"]});
        let state = p
            .plus_request("groups.channels.info", &input.to_string(), post)
            .await?;
        read.push(channel["channelId"].clone());
        if admin || state["adminsOnly"] != true {
            write.push(channel["channelId"].clone());
        }
    }
    Ok(
        json!({"groupId":group["groupId"],"memberId":info["myMemberId"],"roles":[info["role"]],
        "read":read,"write":write}),
    )
}

#[tokio::main]
async fn main() {
    let dir = PathBuf::from(env::args_os().nth(1).unwrap());
    let action = env::args().nth(2).unwrap();
    if action == "cert" {
        let leaf = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&leaf)
            .unwrap();
        fs::write(dir.join("c"), cert.der()).unwrap();
        fs::write(dir.join("k"), leaf.serialize_der()).unwrap();
        fs::create_dir(dir.join("client")).unwrap();
        return;
    }
    let mut p = Profile::open_hosted(&dir.join("client"), [1; 16]).unwrap();
    p.set_hosted_roots(Some(vec![fs::read(dir.join("c")).unwrap()]));
    match action.as_str() {
        "initialize" => {
            let input = json!({"opId":hex::encode([3;16]),"target":"hosted","name":"Team","displayName":"Ada"});
            let result = p
                .plus_request("groups.create", &input.to_string(), post)
                .await
                .unwrap();
            assert_eq!(result["state"], "created");
            assert!(p.pending_hosted().unwrap().is_none());
        }
        "delete" => {
            let list = p.plus_request("groups.list", "{}", post).await.unwrap();
            let group = &list["groups"][0];
            assert_eq!(group["name"], "Team");
            let input = json!({"groupId":group["groupId"],"expectedRevision":group["revision"],"opId":"delete-1"});
            let deleted = p
                .plus_request("groups.delete", &input.to_string(), post)
                .await
                .unwrap();
            assert!(deleted["revision"].is_string());
            assert_eq!(
                p.plus_request("groups.list", "{}", post).await.unwrap()["groups"],
                json!([])
            );
        }
        "invite" => finish(invite(&mut p).await),
        "show" => finish(show(&mut p).await),
        _ => panic!(),
    }
}
