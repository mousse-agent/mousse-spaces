# Mousse Spaces

A local Rust service for Groups and channels. Each Group has its own SQLite file,
owner, roster and permanent `general` channel. The CLI opens the service for one
command at a time. The Rust library also supports signed messages and explicit
device approval. There is no network listener in this version.

New Group files use version 2. Existing version 1 files remain available to
the local CLI without automatic migration. The store checks current access
before returning a message receipt or reading history. A Group's database
contains readable text, so use encrypted local storage.

## Build and verify

Use Rust 1.96, Cargo and a C compiler for bundled SQLite. Check out
[mousse-net](https://github.com/mousse-agent/mousse-net) beside this repository
at `8230f2da447d8bef8a006c600f2223288b6ecf57`. Cargo resolves the sibling
`mousse-net-core` by path, so check the revision separately.

```sh
git -C ../mousse-net rev-parse HEAD
cargo test --locked --test group_isolation
cargo test --locked --test message
cargo test --workspace --locked
cargo run --locked -p mousse-spaces -- --help
```

## Try a Group locally

Provision the data root as an operator-only directory on encrypted local storage
before opening it. The service requires an existing root and assumes its own
directory entry is already durable. The CLI cannot verify
volume encryption. Key files contain raw P-256 secrets. Keep them outside the
database root, restrict access using filesystem permissions and never share them.
Anyone with direct filesystem access can read or alter the databases. This CLI
assumes the operator controls the directory tree and all local input.

From the checkout, run this Bash example with a fresh private directory.
`keygen` writes a new file and prints only the public key. Use a separate key
for each device or bot. Verify public keys independently before approving them.

```bash
set -eu
umask 077
work=$(mktemp -d)
mkdir "$work/data"
spaces() { cargo run -q --locked -p mousse-spaces -- "$@"; }
owner() { spaces "$work/data" "$work/owner.key" "$@"; }

spaces keygen "$work/owner.key"
jo=$(spaces keygen "$work/jo.key")
notes=$(spaces keygen "$work/notes.key")

create_op=$(spaces op)
read -r group me general rev <<< "$(owner create "$create_op" Atlas Mina)"
read -r member rev <<< "$(owner "$group" apply "$(spaces op)" "$rev" member Jo "$jo")"
read -r bot rev <<< "$(owner "$group" apply "$(spaces op)" "$rev" bot Notes "$notes")"
read -r channel rev <<< "$(owner "$group" apply "$(spaces op)" "$rev" channel Design "$me,$member" "$bot")"
owner "$group" info "$channel"

# Rename the channel and remove Jo and Notes in one commit.
read -r channel rev <<< "$(owner "$group" apply "$(spaces op)" "$rev" update "$channel" Review "$me" -)"
spaces "$work/data" "$work/jo.key" "$group" show
spaces "$work/data" "$work/notes.key" "$group" show
owner "$group" show
printf 'Keep the private directory safe: %s\n' "$work"
```

Jo and Notes should see only `general`. Mina should also see Review. The owner
can approve people and admins. A person registers bots against their own device.
Bot access is independent of the owner's channel grants. Bots get visible channel
summaries only. Disabling a bot, revoking its runner or removing its owner cuts
off its access. This version supports one device per person.

For a lost device, the Group owner can use the member ID from `show` to
look up the active device ID and current revision without the lost key.
Only the owner can run this lookup. Revocation also disables the device's bots.

```bash
read -r device rev <<< "$(owner "$group" device "$member")"
revoke_op=$(spaces op)
owner "$group" apply "$revoke_op" "$rev" revoke "$device"
```

## Storage and command contract

- `spaces-core` validates names and selections and hashes canonical operation
  intents. Names use NFC, 1–120 Unicode scalar values and no controls. Channel
  names are unique within a Group under ASCII case folding.
- `spaces-store` locks the root, stages creation in `catalog.sqlite` and checks
  the identity and format of `spaces/<group-id>/space.sqlite` before use. Keep
  the root, catalog and SQLite sidecars together. Use a local filesystem with
  locking and WAL support. A second operator process may receive `busy`.
- `Service::session` takes a Group ID and a local software key. Every read or
  write resolves the public key again against active device or bot bindings.
  The CLI accepts no caller-supplied acting member ID. Only trusted local
  operators should call this API. Never forward remote arguments or private
  keys to the CLI.
- `create` prints Group, member and general IDs followed by revision 1.
  `apply` prints the affected ID and committed revision. IDs are 16 random
  bytes in lowercase hex. Generate a fresh operation ID with `op` per mutation.
  Save it before submitting. On an uncertain result, repeat the same operation,
  key, revision and arguments. Changed intent returns `id_conflict`.
- `show` and `info` return the current revision. After `stale_revision`, reload
  and review the selection before submitting a fresh operation. Channel edits
  replace the complete name, member list and bot list atomically. Include
  yourself. Use `-` for no bots. Each Group supports up to 256 active members,
  256 active bots and 256 channels including `general`.
- Only an included creator or included owner/admin may change a private
  channel. A forced removal can leave it without a manager. The owner can
  promote an existing participant through `Command::SetAdmin` in the store API.
  Inaccessible and unknown channels both return `access_denied`.

### Publication and recovery

Creation reserves the Group ID in the catalog before initializing its database.
The service uses SQLite WAL with `synchronous=FULL`. It checkpoints the reservation,
syncs the root containing the catalog and `spaces/`, then checkpoints, closes
and flushes the Group file. It syncs the Group directory and its entry in
`spaces/` before marking the Group ready. An unpublished Group cannot open a
session. After an interruption, repeat `create` with the same key, operation ID
and names. The service reuses the reservation and any committed bootstrap
receipt and repeats pending syncs.

- On Unix, directory syncs must succeed within the data root, including the
  root itself. Its ancestors need only allow traversal. When provisioning a
  new root, make each new entry durable by syncing its parent directory
  before using the service.
- On Windows, file flushes are required. Directory flushes are best effort.
  Windows can deny directory write handles or reject directory flushes. Creation
  continues in those cases. There is no guarantee that newly created names
  survive sudden power loss on Windows.
- Recovery assumes the filesystem and hardware honor completed flushes and
  the files remain together. Keep backups. A missing database for a ready
  Group is an error and will never be initialized as a new Group.

### Opening interrupted databases

Keep the service root private and exclude other writers, including external
SQLite tools, while the service holds its lock. Clean files are checked in
place through a read-only immutable connection. If SQLite sidecars exist, the
service checks the file types and link counts first, then copies the database
and rollback journal or WAL into a private `.recovery-*` directory beside the
database. SQLite rebuilds the shared-memory index there. Leave enough free
space for this copy and recovery. Mixed rollback and WAL files, orphan
sidecars and multi-database super-journals are unsupported.

Only after checking the recovered catalog format or Group identity and any
required creation receipt does the service open the original for recovery.
The service removes staging files on success and error. An abrupt process
exit can leave private copies behind. Inspect and remove leftover
`.recovery-*` directories with the service stopped. Never remove the original
database's SQLite sidecars as part of that cleanup.
