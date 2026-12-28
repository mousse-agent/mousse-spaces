# Stage 4 interfaces (draft, not frozen)

Base: branch `groups-stage4` @ 9c4a54b (main 19eab8b3 + private routing 7fd046f9 + S1 keeper 24b167e4).
Nothing here is activated: every new capability is absent unless the server is started with
`MOUSSE_SPACES_PRIVATE=1` **and** a keeper and witness are configured. No plaintext private content
ever reaches the server. The format is a draft until the independent protocol assessment.

## Exclusive file ownership

| Worker | Owns (create/edit only these) |
|---|---|
| seal | `crates/spaces-seal/**` (new crate), workspace `Cargo.toml` members line only |
| wire | `crates/spaces-core/src/wire/private.rs` (new), the `pub mod private;` line in `wire.rs`, `crates/mousse-spaces/src/private.rs` (new), the frame allowlist and one dispatch arm per kind in `dispatch.rs` / `lib.rs` |
| store | `crates/spaces-store/src/private.rs`, `crates/spaces-store/tests/private.rs` (new) |
| keeper-net | `crates/mousse-keeper/**` (new crate), `crates/groups-log/src/net.rs` (new) |
| witness | `crates/groups-log/src/durable.rs`, `crates/groups-log/src/witness.rs`, `crates/groups-log/tests/durable.rs` |
| gate | `crates/mousse-spaces/src/gate.rs` (new), the `mod gate;` line in `mousse-spaces/src/lib.rs` |
| client | `crates/spaces-client/src/private.rs` (new), `crates/mousse-spaces-client/src/groups/private.rs` (new), op registration lines in `mousse-spaces-client/src/lib.rs`, `groups.rs`, `groups/hosted/plus.rs` |
| phone | mousse-client `native/mousse-phone-net/src/spaces.rs` allowlist lines only |

Shared files (`Cargo.toml`, `lib.rs` module lists): add only your own line; the integrator resolves.

## seal (spaces-seal)

RFC 9180 base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256. The AEAD is an explicit suite ID, signed into the
`KeyRecord` and into the HPKE key schedule's `suite_id`: **AES-256-GCM (0x0002) is the default** (plan section 11.4);
ChaCha20-Poly1305 (0x0003) is selectable. Labels are RFC 9180's: `"HPKE-v1"`, KEM `suite_id` `"KEM" || 0x0010`,
HPKE `suite_id` `"HPKE" || 0x0010 || 0x0001 || aead_id`. The HPKE construction is written in `spaces-seal/src/hpke.rs`
on RustCrypto primitives (p256, hkdf, sha2, aes-gcm, chacha20poly1305), not taken from an HPKE crate (see the review
item: it should move to a maintained HPKE implementation). Interoperability tests: RFC 9180 A.5.1 (ChaCha20-Poly1305)
and the CFRG test vector for the AES-256-GCM suite (mode 0, kem 16, kdf 1, aead 2).

```rust
pub enum Aead { Aes256Gcm = 0x0002, ChaCha20Poly1305 = 0x0003 }   // Aead::DEFAULT = Aes256Gcm
pub struct ConversationKey { /* aead, 32 random bytes */ } // zeroized on drop
pub struct KeyRecord {                           // signed by the sender's device
    pub aead: Aead,
    pub group: Id, pub conversation: Id, pub epoch: u64,
    pub readers: Vec<Id>,                        // member IDs, sorted (bots: bot IDs in `bots`)
    pub bots: Vec<Id>,
    pub sealed: Vec<(DeviceKey, Vec<u8>)>,       // (recipient device public key, HPKE enc || ct)
    pub author: PublicKey, pub signature: RawSignature,
}
impl ConversationKey { pub fn generate() -> Result<Self>; pub fn generate_for(aead: Aead) -> Result<Self>; pub fn aead(&self) -> Aead; }
pub fn seal(key: &ConversationKey, group: Id, conversation: Id, epoch: u64,
            readers: &[Id], bots: &[Id], devices: &[PublicKey], signer: &SoftwareKey) -> Result<KeyRecord>;
pub fn open(record: &KeyRecord, device: &SoftwareKey) -> Result<ConversationKey>;
impl KeyRecord { pub fn encode(&self) -> Vec<u8>; pub fn decode(b: &[u8]) -> Result<Self>; pub fn verify(&self) -> Result<()>;
                 pub fn sealed_to_exactly(&self, devices: &[PublicKey]) -> bool; }
// A record is accepted (server, private.start/rekey) and used for sending (client) only when it is sealed to
// exactly the readers' enrolled, unrevoked seal devices; otherwise `readers_changed`.
/// Content: AAD = group || conversation || message id || epoch.
pub fn encrypt(key: &ConversationKey, group: Id, conversation: Id, message: Id, epoch: u64, plain: &[u8]) -> Result<Vec<u8>>;
pub fn decrypt(key: &ConversationKey, group: Id, conversation: Id, message: Id, epoch: u64, sealed: &[u8]) -> Result<Vec<u8>>;
```

## store (spaces-store private.rs, extends the routing layer)

- `private_messages.signed` holds a signed `Message` whose `text` is base64 ciphertext; the server never sees plaintext.
- New table `private_keys(conversation, epoch, record BLOB)`. `private_start` takes the first `KeyRecord` (epoch 1).
- `epoch` advances on every reader or bot change (`private_add`, removal on leave, new `private_remove`). A send names its epoch; a send under an old epoch is refused with `readers_changed` (new error `Error::ReadersChanged` mapped to that code) and nothing is stored.
- `private_rekey(id, epoch, record)` stores the record for the current epoch once (only by a reader; record readers must equal the current readers).
- `private_open` also returns the key records a reader may use (epochs whose readers include them, from `reads_from` on).
- Counts and repliers stay as in 7fd046f9.

## wire (spaces-core/src/wire/private.rs) and server

Frame kinds (only when the server echoes `FEATURE_PRIVATE = "private-v0"`):
`private.list {channel}`, `private.start {id, channel, under, with, bots, first, record}`,
`private.send {id, epoch, signed}`, `private.open {id, after}`, `private.add {id, member}`,
`private.remove {id, member}`, `private.rekey {id, epoch, record}`.
Each with `encode`/`decode` like `wire::roles`. Errors: `access_denied`, `readers_changed`, `id_conflict`, `invalid_record`.
Server echoes `private-v0` only when `gate::enabled()` (MOUSSE_SPACES_PRIVATE=1 and keeper+witness configured).

## gate (mousse-spaces/src/gate.rs)

```rust
pub(crate) fn enabled() -> bool;                       // env flag AND gate opened
pub(crate) struct PrivateGate { /* groups_log::gate::ServerGate per Group */ }
impl PrivateGate {
    pub(crate) fn start(&mut self, group: Id, keeper: &dyn groups_log::keeper::Keeper,
                        witness: &dyn groups_log::witness::Witness) -> Result<(), Closed>;
    pub(crate) fn check_release(&mut self, group: Id, reader: Id) -> Result<(), Error>;  // fresh proof
}
```

## keeper-net (mousse-keeper)

A standalone binary `mousse-keeper serve ROOT ADDR KEY` serving `groups_log::durable::SqliteKeeper`
over the same TLS WebSocket framing as mousse-spaces, authenticated by the server's signing key.
`groups_log::net::RemoteKeeper` implements `Keeper` over it (and `RemoteWitness` implements `Witness`).

## witness

`groups_log::durable::SqliteWitness` implementing `Witness` with durable acknowledgement; `SqliteKeeper::with_witness`
calling it before commit (W1), RolledBack/Unavailable as in `witness.rs`.

## client (spaces-client + mousse-spaces-client)

Ops `groups.private.channels|list|start|open|history|send|people|preview|status` exactly as desktop
`src/shared/groupPermissions.ts`; listed in `groups.features` only when the server echoes `private-v0`.
`PrivateConversation.count` = exact replies this reader can read; `repliers: {memberId, botId?}[]`
first-visible order; absent when unconfirmed. Sealing via spaces-seal; device public keys from the
Group directory/devices list.
