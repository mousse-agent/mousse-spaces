# Space locators, proposed version 2

A locator describes a requested action. It grants no access. Anyone can
construct or replace one. Keep pairing codes, passwords, private keys and
credentials out of these records. Never log the source string or the encoded
output. The client does no DNS lookup, discovery, authentication, trust-store
update or device enrollment during preview.

## Transport

| Action | App URI through the fragment prefix | Paste prefix |
| --- | --- | --- |
| Set up a creator connection | `mousse://spaces/connect#msc2_` | `msc2_` |
| Request Group membership | `mousse://spaces/join#msj2_` | `msj2_` |
| Add a device to a member | `mousse://spaces/device#msd2_` | `msd2_` |

Append unpadded RFC 4648 base64url of one canonical CBOR map. Both forms
carry identical bytes. Limit the entire input to 4,096 bytes before decoding.
Match prefixes literally and require zero unused bits. No whitespace,
percent decoding, alternate paths, query parameters or extra fragments.
Legacy links and bare codes have no interpretation here.

## Proposed field assignments

Each row below lists map keys in wire order. Use the Net canonical CBOR
subset with unsigned integer keys, shortest encodings and definite lengths.
Reject duplicate, missing, unknown and out-of-order fields, trailing bytes
and the wrong CBOR type. Nested descriptors are maps. All enum strings are
case-sensitive. An ID is a 16-byte string and a hash is a 32-byte string.
Reserve all-zero IDs and hashes as invalid placeholders. Generate independent
random IDs in real applications.

| Record | Fields |
| --- | --- |
| Connection | 1 version (uint 2), 2 HTTPS origin (text), 3 server fingerprint (hash), 4 trust mode (text), 5 optional TLS pin (hash), 6 purpose (text) |
| Setup | The connection map itself with purpose `creator` |
| Standalone Group invite | 1 version (uint 2), 2 `standalone`, 3 Group ID, 4 invitation ID, 5 expiry, 6 connection with purpose `join` |
| Managed Group invite | 1 version (uint 2), 2 `managed`, 3 Group ID, 4 invitation ID, 5 expiry |
| Add device | 1 connection with purpose `addDevice`, 2 Group ID, 3 member ID, 4 expiry |

A device of the member shows the add-device link. The new device asks to
join that member with its own key, and the member approves it after
comparing the code both devices show. The link grants nothing by itself.

The device layout starts with the descriptor. Its version is carried in
that map and the `msd2_` prefix. Standalone joins require both version
fields. Managed invites cannot supply an origin, server, resolver or pin.
The client would need an independently configured service for that route.

Expiry is unsigned Unix time in milliseconds through 2^63 − 1. The supplied
clock must fit the same range. Require `now < expiry` and at most 24 hours
remaining for a Group invite or five minutes for adding a device. Apply
these checks on import, preview and export. There is no issuance timestamp
or grace interval. Setup carries no expiry. A valid locator cannot prove
that a request is still pending or that an invitation has not been used.

The proposed server fingerprint is SHA-256 of the uncompressed 65-byte
SEC1 P-256 signing public key. Trust mode `ca` omits key 5. Mode `spki`
requires key 5, SHA-256 of the TLS leaf's DER SubjectPublicKeyInfo.
The two hashes describe different keys. Treat the origin, fingerprint,
mode and pin as one binding. Compare the complete `Connection` to any
previously verified binding. A mismatch requires separate review. The
parser cannot verify a certificate, key possession or a claimed fingerprint.

## Destination review

Only canonical `https://host` or `https://host:port` is accepted. The
default port 443 is omitted. Other ports are decimal 1–65535 without
signs or leading zeros. No user information, slash, path, query, fragment,
wildcards or zone identifiers are allowed.

- DNS names use lower-case ASCII letters, digits and interior hyphens.
  Require two or more labels, 1–63 bytes each, at most 253 bytes total.
  Reject a trailing dot, `xn--` labels, numeric or `0x`-prefixed final
  labels, the `localhost` suffix and known metadata hostnames.
- Use dotted-decimal IPv4 or bracketed IPv6 in Rust's canonical display
  form. A loopback literal requires `Context::AllowLoopbackSetup` and the
  setup action. Choose that context only for deliberate same-machine setup.
  A link cannot request the exception.
- `Origin::policy()` returns `Resolve` for DNS. For a future connection,
  call `Origin::check_resolved` on **each** candidate IP, including after
  re-resolution. Reject blocked candidates and any substitution for a
  literal. DNS cannot authorize loopback. Require fresh confirmation of
  `ConfirmPrivate` addresses, including a change from public to private.
  Use the checked address with the original host for TLS. Do not redirect.
- Private IPv4, shared IPv4 space and IPv6 unique-local addresses require
  confirmation. The filter rejects unspecified, multicast, link-local,
  IPv4 0/8, 192.0.0.0/24 and 240/4 addresses. Outside loopback and
  unique-local space it accepts IPv6 only within 2000::/3, excluding
  2001::/32 and 2002::/16. IPv4-mapped IPv6 is rejected.
- Additional exclusions are `metadata.google.internal`, `metadata.goog`,
  `instance-data.ec2.internal`, `metadata.azure.internal`, `100.100.100.200`,
  `168.63.129.16`, `fd00:ec2::254` and `fd20:ce::254`. Address classes
  cannot account for every local route or metadata service. `Public` means
  the filter found no listed restriction. It proves neither reachability
  nor safety.

## API and reproducible fixtures

Use `spaces_client::preview_locator(input, context)` with the system clock
for review. The preview omits Group, invitation and member IDs. Use
`spaces_client::locator::Locator::parse(input, now, context)` for a typed
record. Construct a `Locator` and call `encode(format, now, context)` for
export. Choose `Format::AppUri` or `Format::Paste` and access the resulting
string explicitly with `as_str()`. Errors use fixed codes. Debug formatting
redacts connection details and encoded data.

[Valid vectors](vectors/locators.tsv) give lowercase CBOR hex, paste and
URI per case. [Rejection vectors](vectors/invalid-locators.tsv) pair a
paste with its expected error. Both files are tab-separated with a header.
Use a fixed clock of 1700000000000 ms and remote context except for the
`local` positive case and the negative table, which allow loopback setup.
The synthetic Group, invite and device member IDs repeat bytes 11, 22 and
33 respectively in hexadecimal. Fingerprint and pin repeat 44 and 55.
Invites expire after 3,600,000 ms and the device link after 300,000 ms.
Run `cargo test --locked --test pairing_matrix` for the offline matrix.
