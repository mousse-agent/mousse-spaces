# Space pass v1

A Space pass lets one device use one hosted Space on one managed node boot for
a short time. Mousse Plus signs it; the client presents the opaque bytes in
its `auth` frame; the managed node verifies it. A standalone server refuses
every pass. Code: `spaces_core::pass`. Vectors: [`vectors/pass-v1.json`](vectors/pass-v1.json).

## Encoding

The pass is a mousse-net-core `SignedEnvelope`, the same wrapper as the
hosted relay's admission token and lease block:

```text
envelope = {1: record (bstr), 2: signature (bstr, 64 bytes, raw r ‖ s)}
signature = ECDSA P-256 / SHA-256 over the record bytes (RFC 6979 by the issuer)
```

The record is a canonical CBOR map (deterministic encoding, unsigned integer
keys in ascending order, shortest lengths). Every key below is required
except 15. A noncanonical encoding (such as an integer not in its shortest form), a key not listed, a wrong type, a wrong length or a value above
2^63 − 1 rejects the pass.

| Key | Name | Type | Rule |
|---|---|---|---|
| 1 | domain | text | exactly `"mousse-spaces-pass-v1"` |
| 2 | issuerKeyId | bstr 8 | first 8 bytes of SHA-256 of the issuer's SEC1 public key |
| 3 | passId | bstr 16 | random |
| 4 | spaceId | bstr 16 | |
| 5 | nodeId | bstr 32 | the target node's ID: SHA-256 of the node's 65-byte SEC1 server signing key |
| 6 | epoch | uint | ≥ 1, the Space's assignment epoch |
| 7 | personRef | bstr 32 | opaque per (realm, user, Space) |
| 8 | deviceKeyHash | bstr 32 | SHA-256 of the device's 65-byte SEC1 public key |
| 9 | purpose | text | 1–32 bytes: `open`, `initialize` (`join`, `bot` reserved) |
| 10 | issuedAt | uint | Unix milliseconds |
| 11 | expires | uint | Unix milliseconds |
| 12 | mode | text | `full` or `read_only` |
| 13 | limits | map | `{1: members, 2: storageBytes, 3: historyDays}`, all uint, no other keys; historyDays 0 keeps all history |
| 14 | policyVersion | uint | ≥ 1 |
| 15 | creationOpId | bstr 16 | present exactly when purpose is `initialize` |
| 16 | endpointRef | bstr 32 | opaque per endpoint and Space |
| 17 | bootId | bstr 16 | the target node's current boot |

## Verification

The node pins a set of issuer public keys and checks, in order, stopping at
the first failure (the error code is in brackets):

1. The envelope is at most 1024 bytes and decodes strictly [`malformed`].
2. Key 1 is the domain [`domain`]; the record decodes strictly [`malformed`].
3. A pinned key has the ID in key 2 [`unknown_issuer`] and the signature verifies under it [`signature`].
4. nodeId [`node`], bootId [`boot`] and epoch [`epoch`] equal the node's own values for this Space.
5. purpose equals the operation the client asked for [`purpose`], and creationOpId is present exactly for `initialize` [`operation`].
6. deviceKeyHash equals SHA-256 of the key that signed the auth proof on this connection [`device`].
7. `issuedAt < expires ≤ issuedAt + 600000` [`lifetime`]; `issuedAt ≤ now + 30000` [`not_yet_valid`]; `now < expires` [`expired`]. All times are Unix milliseconds; `now` is the node's clock.

A valid pass does not authorize by itself. The node then requires:

- the auth proof's signed record to carry SHA-256 of the envelope bytes, so a pass works only with the proving device on this connection;
- a staged assignment for spaceId at that epoch whose limits equal the pass's (policyVersion → version, members → max people, storageBytes → max bytes, mode `read_only` → read-only). A difference fails closed;
- for `initialize`, the creationOpId to equal the operation ID in the request, and the staged file to be unclaimed or initialized by the same operation;
- for `open`, the device to be an enrolled, active member of the Space.

The session ends when the pass expires unless the client renews it in place.

## Renewal in session

On an open managed session the client may send `reauth` with body
`{1: pass envelope bytes}`. The node runs the verification above for the
session's purpose and device, and requires the same Space, assignment and
policy as the admitting pass and an expiry later than the current pass's.
On success the session deadline becomes the earlier of the new expiry and the
assignment lease, the close timer re-arms, and the reply is `ok` with
`{1: new session end, Unix milliseconds}`. Any failure closes the session,
as for other errors. Without a renewal the session closes at expiry.

The node checks the deadline again once it holds the session: a `reauth`
that arrived before expiry but is handled after it is refused and the
session closes. The reported end is the same value the deadline uses.

`spaces-client` renews by itself when about 30% of the current pass's
lifetime remains, asking a pass provider the host supplies. The node also
closes a socket that is quiet for 60 seconds, so an idle client sends a
small read within 45 seconds of its last request when renewal is not due
sooner.

## Auth frame

`initialize` and managed `open` use the existing `hello`/`challenge`/`auth`
exchange with `frame.group = spaceId`. Body additions:

| Body key | Purpose | Value |
|---|---|---|
| 1 | both | `"open"` or `"initialize"` |
| 9 | both | pass envelope bytes |
| 10 | initialize | operation ID (16 bytes) |
| 11 | initialize | Group name |
| 12 | initialize | owner display name |

The signed auth record (`mousse-spaces-auth-v1`) adds key 13 = SHA-256 of
the pass envelope, and for `initialize` keys 14, 15, 16 = operation ID, name
and display name.
