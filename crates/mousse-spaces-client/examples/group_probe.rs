//! Loopback integration with Plus's account test. Only the parent holds
//! the HTTP session. The embedded profile talks directly to the WSS node.
use mousse_spaces_client::Profile;
use serde_json::json;
use std::{
    env, fs,
    io::{self, Read, Write},
    path::PathBuf,
};

async fn post(path: &'static str, body: Vec<u8>) -> Option<(u16, Vec<u8>)> {
    writeln!(io::stdout(), "{path} {}", hex::encode(body)).unwrap();
    io::stdout().flush().unwrap();
    let mut header = [0; 6];
    io::stdin().read_exact(&mut header).unwrap();
    let status = u16::from_be_bytes(header[..2].try_into().unwrap());
    let mut answer = vec![0; u32::from_be_bytes(header[2..].try_into().unwrap()) as usize];
    io::stdin().read_exact(&mut answer).unwrap();
    Some((status, answer))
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
        _ => panic!(),
    }
}
