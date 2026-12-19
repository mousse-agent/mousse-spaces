# Creator code exchange v1 (proposal)

**Pending independent protocol review.** The
[implementation](../crates/spaces-core/src/creator_pairing/mod.rs) runs on
an unclaimed standalone server. The only successful result is a confirmed
device public key and claim ID. The listener then persists that key as the
single creator and retires the code.

## Transport

The listener carries the exchange on one socket with no Group, using the
usual frames. Each body is a map with one byte string at key 1.

| Request | Body | Reply |
| --- | --- | --- |
| `pair.hello` | client nonce (32 bytes) | `challenge` with the signed hello |
| `pair.begin` | Begin | `ok` with Reply |
| `pair.finish` | Finish | `ok` with the claim ID |

The socket's random 16-byte handle is the local channel handle. Any failure
returns the error `pairing_failed` and closes the socket. A socket that closes
mid-attempt cancels its attempt. Once a creator is set, `pair.hello` fails.
The operator issues the code with `Server::issue_creator_code` or
`serve ... @CREATOR_FILE`. The setup link carries the listener origin, the
server key fingerprint and the TLS leaf pin. The client
(`Endpoint::claim_creator`) requires the link to match its trusted endpoint,
then checks the TLS pin and the signed hello against that server key.
The client saves the key and claim before sending Finish. After a lost
reply, a creator `auth` with that key reports whether it was installed.

## Local inputs and lifetime

1. Start from a [setup locator](locators.md). Check the exact origin, trust
   mode, optional pin and server fingerprint against a separately trusted
   connection. Require the fingerprint to equal the Net public key fingerprint,
   SHA-256 of the uncompressed 65-byte P-256 SEC1 server key. Only setup
   allows this flow. The loopback exception remains explicit. This comparison
   does not perform DNS resolution, certificate verification or discovery.
2. The server holds a single volatile invitation. It uses Net
   `DirectCode::generate_avoiding` with an empty lookup set. The first four
   canonical ASCII symbols are the lookup. The other eight ASCII bytes are
   the password. Deliver the code privately and separately from a link.
3. The initiator uses a dedicated creator device key distinct from the server
   key. The caller supplies a fresh nonzero 16-byte claim ID before starting.
   Client and server draw independent nonzero 32-byte nonces. The server
   rejects a nonce equal to the client's or any challenge nonce it has
   already issued for this code, including cancelled and timed-out attempts.
   A rejected draw produces no signed hello and spends no attempt.
4. One local channel handle owns the current attempt. A different handle
   cannot replace or consume it. The handle represents the transport owner's
   connection identity and never comes from the peer. Issuing a challenge
   spends one of five attempts, including abandoned attempts. Charge before
   signing or doing CPace work. Consume a step before parsing its reply.
   Cancellation or failure requires a new challenge. Success retires the code.
5. Use Unix milliseconds through `2^63 - 1`. The code expires at issue time
   plus 600,000 ms. The exclusive attempt deadline is the earlier of code
   expiry and challenge time plus 60,000 ms. Neither leg extends it.
   The server checks the caller's clock on every operation and discards the
   slot on clock rollback. The client rejects a finish before its start time.
   The offline caller must drive `tick` for idle expiry and drop abandoned
   client state. Net owns the zeroizing code, secret and CPace key material.

## Proposed bytes

All maps use Net canonical CBOR with ascending unsigned keys. The tables
use explicit field numbers. Quoted literals are exact UTF-8 text. Other
values are byte strings unless marked uint. No optional fields, extra keys,
trailing bytes or alternative encodings. Each received body is capped at
512 bytes before decoding. Errors exposed by the exchange are uniformly
`pairing_failed`. This does not imply timing indistinguishability.

An envelope is `{1: recordBytes, 2: signature}` encoded by Net
`SignedEnvelope`. The signature is deterministic ECDSA P-256 with SHA-256
over exactly the encoded record, raw 32-byte r followed by 32-byte s.
The hello is the existing server-signed Space challenge. Before CPace,
verify the selected server key, echoed client nonce, exact domain and
version, signature and a remaining lifetime in (0, 90,000] ms: the
60,000 ms challenge lifetime plus 30,000 ms of clock skew, as in
`spec/pass.md`.

| Value | Canonical map or bytes |
| --- | --- |
| Hello record | `{1:"mousse-spaces-hello-v1", 2:1 (uint), 3:clientNonce, 4:challengeNonce, 5:deadline (uint), 6:serverKey}` |
| Channel identifier `ci` | `{1:"mousse-spaces-code-v1", 2:canonicalOrigin (text), 3:serverFingerprint, 4:lookup (text), 5:"creator", 6:clientNonce, 7:deviceKey}` |
| Begin | `{1:lookup (text), 2:"creator", 3:deviceKey, 4:A}` |
| Reply | `{1:B}` |
| Transcript | `{1:ci, 2:A, 3:B, 4:C}` |
| Device proof record | `{1:"mousse-spaces-pair-v1", 2:challengeNonce, 3:claimId, 4:SHA256(transcript)}` |
| Finish | `{1:C, 2:encodedDeviceProofEnvelope, 3:claimId}` |

Use Net CPace with `prs = DirectSecret::as_bytes()`, `sid = challengeNonce`,
`ci` as encoded above, and empty associated data on both sides. Neither
the password nor its hash is a protocol field. Both keys are validated
uncompressed SEC1 points. Lookup must match Net's four canonical symbols
without input folding. The exact CPace messages are byte strings throughout.

- A is 34 bytes, `20` hex, 32 bytes of initiator point, then `00` hex.
- B is 98 bytes, the same framing for the responder point followed by the
  64-byte responder confirmation.
- C is the 64-byte initiator confirmation. The client checks B before
  signing. The server checks C, reconstructs the exact proof record and
  verifies the signature with the device key from Begin. Both parties reject
  nonempty peer associated data and discard the intermediate session key.

The transcript embeds the **encoded bytes** of `ci` as a CBOR byte string.
It includes both confirmation tags. No transport wrapper, channel handle,
code, key material from CPace or requested privilege is added to that map.

## Public synthetic example

[Fixed context rows](vectors/creator-context-v1.tsv) contain a label and
lowercase hex separated by one tab. They pin the public keys, fingerprint,
claim, nonces, channel identifier and unsigned hello record.
[Exchange rows](vectors/creator-exchange-v1.tsv) pin all eleven public
outputs, including both signed envelopes and the transcript digest. The
test runs the exchange twice and compares both results with the fixture.
These deliberately predictable inputs are exclusively for this example.

| Input | Value |
| --- | --- |
| Origin and trust | `https://team.example:8443`, `ca` |
| Clock at all steps | 1700000000000 ms |
| Synthetic P-256 scalars | Server 1, device 2, each big-endian and zero-padded to 32 bytes |
| Claim | 16 bytes of hex aa |
| Code draw | Consecutive byte values 00 through 0b hex, passed to Net's generator |
| Client nonce draw | 20 through 3f hex |
| Server nonce draw | 40 through 5f hex |
| Initiator scalar draw | 60 through 7f hex |
| Responder scalar draw | 80 through 9f hex |

Net consumes the scalar draws in its own sampler. The vector test takes no
external input. Its eleven output rows are prefixed with `creator-v1`, then
a tab, label, tab and lowercase hex. They contain only synthetic public
protocol data. The full code, password, private keys and intermediate
session key are never emitted. To exercise the profile and display the
generated exchange in a single invocation, use

```sh
cargo test --locked -p spaces-core --lib creator_pairing:: -- --show-output
```

Before any activation, review the transcript, context binding and generated
bytes independently. Future work includes real connection ownership, timers,
source and server admission limits, private code delivery, secure creator key
storage, durable single-use grant transactions and lost-reply reconciliation.
The server must assign scope independently of client input.
