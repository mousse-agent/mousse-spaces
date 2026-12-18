use spaces_client::{pin, Endpoint};
use spaces_core::wire::Action;
use spaces_store::SoftwareKey;
use std::{env, fs, net::SocketAddr, path::PathBuf};
#[tokio::main]
async fn main() {
    let dir = PathBuf::from(env::args_os().nth(1).unwrap());
    let read = |name: &str| fs::read(dir.join(name)).unwrap();
    let key = |name: &str| SoftwareKey::from_secret_bytes(&read(name).try_into().unwrap()).unwrap();
    let action = env::args().nth(2).unwrap();
    assert!(matches!(action.as_str(), "cert" | "initialize" | "open"));
    if action == "cert" {
        let leaf = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .self_signed(&leaf)
            .unwrap();
        fs::write(dir.join("c"), cert.der()).unwrap();
        fs::write(dir.join("k"), leaf.serialize_der()).unwrap();
        return;
    }
    let addr: SocketAddr = env::args().nth(3).unwrap().parse().unwrap();
    let e = Endpoint::pinned(
        addr,
        read("c"),
        pin(&read("c")).unwrap(),
        key("identity.key").public_key(),
    );
    let device = key("device");
    let space = read("id").try_into().unwrap();
    if action == "initialize" {
        e.initialize(&device, space, read("pass"), [3; 16], "Team", "Ada")
            .await
            .unwrap();
    } else {
        let mut client = e.open_managed(&device, space, read("pass")).await.unwrap();
        client.command([4; 16], Action::DeleteGroup).await.unwrap();
    }
}
