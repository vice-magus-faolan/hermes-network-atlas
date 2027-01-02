# Network Atlas operator runbook

Select a profile, read existing knowledge, then configure collection as needed.
Reading inventory does not require scan or SSH grants.

## Installation and support

Supported Hermes releases are listed once, in the
[README](../README.md#requirements-and-installation).
The plugin declares `ruamel.yaml>=0.18.16,<0.19` for bounded legacy-policy parsing
during explicit conversion and recovery-path comparison. Legacy grants are never
a runtime policy fallback.

Replace PROFILE with an existing profile's name (`default` for the default
profile), COMMIT_SHA with an immutable 40-character Atlas commit, and uppercase
ID placeholders with returned IDs. Use the first column of `git ls-remote` below
for current main, or copy the full commit from a revision reviewed on GitHub.
`-p` selects the profile for each invocation.

```sh
hermes profile list
git ls-remote https://github.com/vice-magus-faolan/hermes-network-atlas.git refs/heads/main
hermes -p PROFILE plugins install https://github.com/vice-magus-faolan/hermes-network-atlas.git --ref COMMIT_SHA --no-enable
```

Hermes asks before it installs `ruamel.yaml`. Without a terminal it skips the
dependency and leaves the plugin unprepared until `plugins enable` prepares it.
In a script, pass `--yes-deps` to consent in advance.

### Before you enable

Identify the profile's Atlas history first. Use exactly one case:

- If you have never run `convert-legacy` and `network-atlas/config.yaml` or
  `network-atlas/atlas.sqlite3` exists, follow
  [first migration](#convert-legacy-policy-and-storage).
- If you converted before and later removed the plugin, follow
  [retained-data recovery](#re-enable-or-reinstall-with-retained-data).
- If you can't tell which case applies, stop and check your backups before you
  enable. A missing file or binding does not prove first use, and a successful
  status with zero devices does not prove recovery.

Never restore an old full-grant config or rerun conversion as a shortcut: either
can bring back collection grants you revoked. A deliberate empty start is a
separate [clean reset](#intentional-clean-reset-and-readback).
For a new installation with no Atlas history, continue with:

```sh
hermes -p PROFILE plugins enable network-atlas
hermes -p PROFILE plugins show network-atlas
hermes -p PROFILE network-atlas --help
```

Install scans the artifact and resolves dependencies, which may need network
access. Resolver errors indicate dependency or network problems; security scan
findings need inspection of the reported plugin file before installation.
Enable changes the selected profile's plugin selection. Hermes attempts
to hot-reload a responding gateway: slash commands can become available there
immediately, while Atlas's Python tools wait for a new session. If no gateway
responds, the CLI prints the fallback `hermes gateway restart` hint. A fresh CLI
process loads enabled plugins when it starts. See
[Hermes plugin documentation](https://hermes-agent.nousresearch.com/docs/user-guide/features/plugins).

### Pinned installs, upgrades and rollback

An install made with `--ref COMMIT_SHA` is recorded as pinned; the compatibility
tests check this on every tested release. Hermes 0.23 added plugin auto-update
(off by default there), and Hermes 1.0 turns it on by default. Its update check
reports a pinned Git install as `pinned` and skips it, so Atlas stays at the
commit you reviewed. You do not need to turn auto-update off for a pinned Atlas.
Moving to another commit is always an explicit reinstall with a new `--ref`.

To upgrade to NEW_SHA, or roll back to OLD_SHA:

1. Stop every Atlas writer: sessions, gateways and other profiles that write
   the same store.
2. Back up the selected database before you change any code. Ask the installed
   revision which file it uses:

   ```sh
   hermes -p PROFILE network-atlas status
   ```

   Copy the exact `database_binding.database_path` into ATLAS_DB. Set BACKUP to a
   private directory that does not exist yet, outside the profile:

   ```sh
   ATLAS_DB=/absolute/path/from/database_path
   BACKUP=/absolute/private/atlas-backup-UNIQUE
   umask 077
   test -f "$ATLAS_DB" && mkdir "$BACKUP"
   ```

   If that succeeds, run the SQLite backup script from
   [back up retained data](#back-up-retained-data-before-removal-or-reset) in the
   same shell. It writes `$BACKUP/atlas.sqlite3`. This step does not change the
   policy. Stop here if any command fails.

   - If status fails or has no `database_binding`, do not guess the path. A
     profile that still uses the legacy `network-atlas/atlas.sqlite3` and was
     never converted follows [first migration](#convert-legacy-policy-and-storage)
     instead of these steps. Otherwise establish ATLAS_DB with
     [recover the selected binding](#recover-the-selected-binding).
   - If the file does not exist and this profile never stored anything, there is
     nothing to back up, and you skip step 4. If you expected history, stop.
3. Install the chosen commit over the current one. `--force` replaces the
   installed code; Hermes treats a reinstall from the same source as an update.
   Add `--yes-deps` in a script. Review any security-scan findings it prints.
   For a rollback, use OLD_SHA here.

   ```sh
   hermes -p PROFILE plugins install https://github.com/vice-magus-faolan/hermes-network-atlas.git --ref NEW_SHA --force
   ```

4. On every upgrade to a newer revision, keep writers stopped and run the
   [store upgrade](endpoint-checks.md#sharing-and-upgrades) in a fresh process:

   ```sh
   hermes -p PROFILE network-atlas upgrade-store --writers-stopped
   ```

   Do not wait for a warning: `status` and `query` read schema 1 to 5 stores
   without reporting that writes need an upgrade. Repeating the command on a
   current store is harmless. Continue only if it returns `"upgraded": true`. If
   it returns an `error`, keep writers stopped, fix the reported cause and run it
   again. If other profiles share this database, install a compatible revision
   in each of them before their writers restart.

   Skip this step when you roll back: `upgrade-store` cannot downgrade a store.
5. In fresh processes, check the installed revision, the policy and the data
   before restarting writers:

   ```sh
   hermes -p PROFILE plugins show network-atlas
   hermes -p PROFILE network-atlas status
   hermes -p PROFILE network-atlas query --query-json '{"limit":10}'
   ```

An older revision cannot open a store whose schema is newer than it supports.
If `upgrade-store` raised the schema, roll back only by restoring the pre-upgrade
backup, and only if nothing was written since; otherwise stay on the newer
revision and keep both copies. To see whether it did, set BACKUP to the directory
of the pre-upgrade backup, not one made for the rollback, and compare its schema
with the `schema_version` that `upgrade-store` returned:

```sh
python3 -c 'import sqlite3, sys; print(sqlite3.connect(sys.argv[1]).execute("PRAGMA user_version").fetchone()[0])' "$BACKUP/atlas.sqlite3"
```

If the numbers match, the schema did not change and does not block a rollback to
the revision you upgraded from. Rolling back a first migration is covered in
[convert legacy policy and storage](#convert-legacy-policy-and-storage).

## Profile-local configuration

Resolve the selected profile before opening files:

```sh
hermes profile show PROFILE
```

Use the reported profile home, not the current directory or plugin checkout.
Normally it is `~/.hermes` for default or `~/.hermes/profiles/NAME` for a named
profile; `HERMES_HOME` can override it. Paths beneath that home are:

| Path beneath the selected home | Purpose |
| --- | --- |
| `config.yaml`: `plugins.entries.network-atlas.settings.policy` | Native operator-controlled Atlas policy |
| `plugin-data/network-atlas/atlas.sqlite3` | New default knowledge, immutable evidence and history |
| `network-atlas/exports/` | Optional generated maps, never authoritative |

Atlas declares one dictionary setting, `policy`, in its native `config_schema`.
Use Hermes's config CLI to replace the complete policy value, not model tools or
a second Atlas config file. Include every grant and setting you intend to retain:

```sh
hermes -p PROFILE config set plugins.entries.network-atlas.settings.policy '{"networks":{}}'
```

This replacement removes omitted network and SSH-host grants, but also drops any
omitted store binding. To revoke all collection grants, follow
[Stop collection offline](#stop-collection-offline): preserve the recorded database
binding and verify no grants in a fresh status, including on converted profiles.
If an earlier empty-policy replacement produces missing-binding guidance, use
that procedure's binding-only recovery; do not rerun conversion or restore the old
full-grant config.
Do not use the Desktop settings JSON editor or `ctx.set_config` for grant removal:
their merging writer retains omitted keys, and writing `{}` there does not clear
existing grants.

Keep the selected profile home and native configuration private. Modes 0700 for
directories and 0600 for files are the recommended boundary; Atlas does not
enforce them. With the tested stock Hermes releases on Linux, the public storage
helper creates `plugin-data/` and `plugin-data/network-atlas/` using the process
umask: 0755 under 0022, or 0700 under 0077. Even a query can create these
directories, without creating a database.

Atlas creates a new database as 0600. It resets the selected database file to
0600 on every writable open, including an existing shared database, so a looser
mode set for cross-UID sharing does not last. Atlas does not tighten existing
directories or repair permissions on native config, WAL sidecars, backups or
unselected legacy stores. A private database file does not make directory names,
native config, exports or backups private. Review the selected home, its parent
directories, its files and any shared target under your normal filesystem policy
before use. Installation does not repair permissions. Same-UID processes remain
trusted regardless of mode bits.

An absent setting or empty object grants no collection. Atlas validates the
returned values. Unknown keys, invalid numbers, and noncanonical or overbroad
scopes refuse the action with exit 2 and `applied=false`, `persisted=false`.
The commands stay registered so you can repair or convert. Hermes loads, caches
and refreshes the policy, including any last-known-good fallback and the snapshot
a running worker holds. Revocation therefore takes effect when Hermes delivers
the new policy, not necessarily at once. Start a fresh session after policy
changes when needed, and stop active collectors before changing sensitive grants.

The following is the shape of the `policy` value (shown as YAML for readability),
not a standalone file. It enables passive collection only. Replace
`192.168.1.0/24` with your LAN; active, endpoint and SSH collection stay disabled:

```yaml
version: 1
networks:
  home:
    cidr: 192.168.1.0/24
    discovery:
      passive: true
      ping: false
ssh:
  enabled: false
  hosts: {}
retention:
  stale_after_days: 14
render:
  include_addresses: true
  include_interfaces: false
```

### Collection grants and limits

- `networks.NAME.discovery.passive` and `ping` default false. IPv4 scopes have at
  most 256 addresses; IPv6 is passive-only. Routes never add scan scopes.
- Active discovery and endpoint checks default to RFC1918 (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`) and IPv4 link-local (`169.254.0.0/16`) scopes.
  Other ranges, including documentation ranges, require the strict boolean
  `networks.NAME.allow_public: true` for that exact network, in addition to its
  enabled collection method. The default is false. This is not an exemption from
  IPv4/size, sensitive-destination, port or resource limits.
- `discovery.icmp_echo` defaults false and requires `ping: true`. TCP ports default
  to `[80, 443]`; choose at most four distinct ports in 1..65535, excluding 4403.
  ICMP-only uses `tcp_ports: []`. See [host-discovery policy](host-discovery-policy.md).
- Endpoints need the master `networks.NAME.endpoints.enabled: true`, independently
  of discovery or SSH, and at least one nonempty protocol list or port choice. TCP and UDP use
  their own `tcp_ports`/`udp_ports` selections; UDP-only uses empty/omitted TCP.
  `enabled: false` pauses both, retaining valid native settings lists for later
  re-enable; status shows only effective selections. Each list
  accepts up to 32 distinct integer ports in 1..65535; TCP excludes 4403 and UDP
  excludes 7, 19 and 4403. The full address × (TCP + UDP selections) grid
  must fit `limits.observations` before any traffic (at most 16 protocol/port pairs
  on a /24 with the hard 4096-record ceiling). For a standing mixed-protocol example
  and unchanged runtime budgets, see [endpoint policy](endpoint-checks.md#operator-policy).
  These lists are what is allowed. Optional `endpoints.defaults` and `endpoints.groups`
  name smaller sets of allowed ports for one check; only the ports that check uses count
  against the limit. See [defaults and groups](endpoint-checks.md#allowed-ports-default-ports-and-groups).
  On a private or link-local network, `endpoints.choose_tcp_ports: true` or
  `choose_udp_ports: true` lets each check name its own ports without listing them first;
  see [choosing ports](endpoint-checks.md#choosing-ports-per-check-on-a-private-network).
- SSH needs `ssh.enabled: true` and a host entry such as
  `lab-a: {alias: lab-a, inspect: true}` under `ssh.hosts`, referencing an existing
  OpenSSH alias. Stored knowledge or a previous success cannot grant access.
- `retention.stale_after_days` defaults to 14 (1..3650). It marks age, not deletion.
  `render.include_addresses` defaults true; `include_interfaces` defaults false.
- `limits` may only lower hard ceilings: command 15s, host 10s, operation 120s,
  four concurrent probes, 1 MiB output, 4096 observations, 4096 input characters,
  100 results, offset 10000, and 5000ms SQLite busy wait. Budgets can leave work
  unstarted; a permitted /24 does not guarantee completion on a real network.

A refusal names `networks.NAME.allow_public`. First check the CIDR for typos such
as `192.186.1.0/24`; do not opt in merely to silence an error. Use the native policy
setting described above to add `allow_public: true` only for a deliberately
authorized non-private network. `status` lists the boolean in `configured_scopes`
for each named network. It does not automatically grant or start collection.
Public passive collection and stored query/map reads need no public opt-in,
even when active methods are configured. Revoking the opt-in preserves history
but refuses saved active-batch reconciliation and endpoint resume/preview/continue;
automatic batch selection and status guidance omit those ineligible actions.
Restore that network's grant only if still intended; old evidence is not authority.

Limit keys are `command_timeout_seconds`, `host_timeout_seconds`,
`operation_timeout_seconds`, `concurrent_probes`, `output_bytes`, `observations`,
`input_chars`, `result_count`, `page_offset`, and `busy_timeout_ms`. Each takes a
positive integer no larger than the ceiling above. `observations` also caps probe
outcomes per batch. Policy allows at most 32 named
networks and 32 SSH hosts. Names and aliases use 1–64 ASCII letters, digits,
underscores or hyphens and must start with a letter or digit. YAML booleans must
be `true` or `false`, not strings or numbers.

### Shared knowledge, local authority

To share knowledge, add the same absolute `.sqlite3` path to each profile's policy:

```yaml
store:
  shared_sqlite_path: /srv/private-atlas/atlas.sqlite3
```

Each profile keeps its own policy and exports. This selects a database; it does
not copy or merge the default store. Readers can query another profile's evidence,
including endpoints, but cannot apply its batches or inherit collection, inspection
or resume permissions. Keep the shared file private. See
[shared endpoint queries](endpoint-checks.md#sharing-and-upgrades).

### Cloning a converted profile

A native config-only profile clone copies Atlas's policy, including its grants
and any absolute `store.shared_sqlite_path`; it does not rebind that path to the
clone's home. Conversion and the binding-only stop both write such an explicit
path, even for a default profile's local store. A later `--clone` of that stopped
profile therefore shares the parent's database too, although its policy has no
collection grants. A clone that keeps an absolute binding reads and writes the
source's database; it is not an independent copy. A config-only clone with no
explicit store binding starts with its own empty default store and does not copy
local history. The tests exercise this with the real native clone and public
Atlas actions.

Before running collection or making inventory changes in a clone, run
`hermes -p CLONE network-atlas status`. Its `database_binding` contains the selected
resolved `profile_home` and `database_path`, including managed-directory symlinks
and explicit shared paths. Compare the source and clone's `database_path`: equal
paths select the same store, even when their `profile_home` values differ. Different
paths do not prove physical isolation (for example, hard links can alias a file).
An absent store still reports its selected path without initializing it. Status
does not copy, migrate, rebind, repair or collect; native managed directories can
still be created as described above. Model-tool status, `/network status` and
CLI `query` omit this filesystem binding; use the local operator `status` command
to inspect it, and keep its output private. This is a disclosure boundary, not
isolation from other same-UID tools or processes.

Also inspect the complete native policy for copied grants before collection.
Sharing is intentional when the inherited path is retained. Each caller still owns evidence by its own
resolved home and keeps local exports; copied grants do not authorize applying
the source profile's saved batches. A clone does, however, inherit the configured
grants for NEW collection until you explicitly replace them.

To choose independent EMPTY history instead, stop affected writers and use the
native replacing config CLI to set the clone's complete policy without `store`.
For example, the following also deliberately revokes every collection/SSH grant:

```sh
hermes -p CLONE config set plugins.entries.network-atlas.settings.policy '{}'
hermes -p CLONE network-atlas status
hermes -p CLONE network-atlas query --query-json '{"limit":10}'
```

Include every intended grant when replacing the policy, or explicitly select
another absolute shared path. Do not use the merging settings writer to remove
an inherited binding. Rebinding selects a store; it does not copy, split, merge
or rewrite existing history or ownership. Preserve the source and any existing
clone-local store and investigate unexpected inventory before writing. Moving
populated history between owners is not provided by this clone procedure.

### Convert legacy policy and storage

Use this procedure only for a **first migration**, chosen in
[before you enable](#before-you-enable). It is not recovery for a profile that
was already converted.
Retained legacy settings may contain grants you later revoked. Conversion
therefore refuses before copying a database or writing settings unless you pass
`--accept-legacy-policy`, or native policy already equals the complete conversion
result. Inspect the entire legacy config privately before accepting it: the flag
imports **all** its settings and grants, including any you revoked. It is not a
recovery flag. Atlas has no record that can tell a first migration from lost
settings or an interrupted settings commit.

If you upgrade without converting and the old `network-atlas/atlas.sqlite3`
still exists, Atlas refuses to run and tells you to convert. You can point
`store.shared_sqlite_path` at a new file instead, but that starts an empty
inventory. Atlas also refuses an explicit binding to a missing file when that
path is the managed conversion destination or the legacy policy's shared store.
Neither a missing
nor an existing destination proves whether conversion happened. Normal actions
may read the legacy `network-atlas/config.yaml` (at most 64 KiB) to decide on
this refusal, but never use its grants as runtime policy.

1. Stop every Atlas writer, including sessions/gateways using the old version and
   other profiles writing the same store. Keep writers stopped and do not edit
   native or legacy settings until conversion/recovery finishes. Make a consistent
   private SQLite backup using your existing backup procedure, including WAL data.
2. Install the reviewed new revision without starting collection. Privately inspect
   the complete legacy `network-atlas/config.yaml` (if present) and confirm every
   setting and grant remains intended. If installed with `--no-enable`, enable
   the plugin selection to expose its converter, keeping workers stopped. This
   does not migrate data or start collection; normal actions still refuse an
   unbound retained legacy store. Enable's dependency resync may need network.
   If you already guessed a binding, first follow the guarded clearing step below.
   Only for this deliberate first migration, explicitly accept that policy in a fresh CLI:

   ```sh
   hermes -p PROFILE plugins enable network-atlas
   hermes -p PROFILE network-atlas convert-legacy --writers-stopped --accept-legacy-policy
   hermes -p PROFILE network-atlas status
   hermes -p PROFILE network-atlas query --query-json '{"limit":10}'
   ```

3. Compare IDs, history and returned grants before restarting writers. The converter
   copies a legacy default store into managed storage with SQLite backup, including
   committed WAL rows; it retains schema, receipts and resolved-home ownership.
   It then writes the complete policy through native `set_config`, binding the
   new database explicitly. Exports keep their original profile-local location.
   An explicit `store.shared_sqlite_path` stays in place, even when it names a
   legacy location: this converts policy only, never makes private shared-store copies.

#### Clear an absent guessed binding before first migration

Use this only after independently establishing that conversion never occurred,
with all writers stopped and the complete legacy policy still intended. Privately
record the current native policy and its exact guessed `store.shared_sqlite_path`
as ATLAS_BINDING, resolving directory/file links and checking mounts. A missing file
alone cannot establish first migration. If the selected file exists, or the binding
is a dangling link, stop and preserve both stores/configurations instead; do not clear
the binding, overwrite/merge data, or delete an empty store to force conversion.

Set ATLAS_HOME to the selected profile home and BACKUP to a new private directory.
This preserves the original native config, then uses the native replacing CLI,
not the merging settings writer, to remove the guessed binding and all native grants:

```sh
ATLAS_HOME=/absolute/selected/profile-home
ATLAS_BINDING=/absolute/guessed/atlas.sqlite3
BACKUP=/absolute/private/first-migration-backup-UNIQUE
umask 077
test ! -e "$ATLAS_BINDING" &&
test ! -L "$ATLAS_BINDING" &&
mkdir "$BACKUP" &&
cp "$ATLAS_HOME/config.yaml" "$BACKUP/config.yaml" &&
test ! -e "$ATLAS_BINDING" &&
test ! -L "$ATLAS_BINDING" &&
hermes -p PROFILE config set plugins.entries.network-atlas.settings.policy '{}' &&
hermes -p PROFILE config get plugins.entries.network-atlas.settings.policy
```

Require exactly `{}` in the readback; it is not acceptance of the legacy grants.
Continue with the explicit `convert-legacy --writers-stopped --accept-legacy-policy`
command above in a fresh process. The converter still refuses conflicting settings
or divergent existing stores and retains originals. Do not restore the full saved
native config as a shortcut; preserve it for private comparison/recovery.

An earlier revision may already have initialized an empty guessed store. Compare
its stable IDs, saved batches and complete history read-only with the expected
legacy inventory or verified backup. Successful zero-device status with missing
expected history identifies a mismatch, not recovery or proof of no prior conversion.
Preserve both stores and configurations for operator recovery; the clearing step
does not apply to an existing file, and conversion must not overwrite it.

Conversion preserves the source and destination schema versions; it is not a
schema upgrade. If the selected converted store is schema 1..5, keep writers
stopped and deliberately run `hermes -p PROFILE network-atlas upgrade-store --writers-stopped`
after conversion finishes, before restarting writers. Upgrade changes only the
selected destination (or deliberately selected shared file), not retained originals.
Do not replay conversion after upgrading the destination: its schema now differs
from the original, so the exact-copy retry correctly refuses. See
[shared-store upgrade procedure](endpoint-checks.md#sharing-and-upgrades).

`--writers-stopped` attests that you stopped writers; Atlas does not detect
processes. `--accept-legacy-policy` accepts the legacy settings before any
effect, but does not override conflicting native policy or stores. Originals are
kept in place, never renamed or deleted. Existing nonempty native settings and an
existing destination must match the conversion exactly. Divergent stores or
settings refuse without overwrite or merge. The converter compares the complete
logical history and watches for commits to the source from other connections,
up to a final check just before it publishes the copy (or reuses an equal one).
A detected change refuses conversion. This check is not a write lock: a commit
after it can still race publication and the separate native settings write.
Keep all writers stopped and settings unchanged until conversion completes.
Conversion is not a live migration.

A catchable failure before publication removes the converter's own temporary
copy. SIGKILL, a process crash or power loss can bypass cleanup and leave private
`.atlas-convert-*.sqlite3` files in the destination directory; these are not
automatically reused or deleted. Keep originals, WAL sidecars, any published
destination and all unknown/foreign copies intact. With writers stopped and the
complete legacy policy still intended, repeat the command with
`--accept-legacy-policy` in a fresh CLI: it makes a new copy if no destination exists, or reuses
only an equal completed destination. A failure after DB publication but before
settings commit likewise leaves that complete copy for cold retry. Investigate
remnants using private consistent backups and your existing SQLite recovery
procedure; a temporary filename alone proves neither ownership nor completeness
and is not permission to delete or promote it.

Do not resume old and new writers together. Once native history changes, replaying
the converter against old originals correctly conflicts. Preserve both stores and
repair the selected binding deliberately; never delete history to force a retry.
Conversion and backup are explicit operator actions, never part of installation,
registration or a query.

To roll back a first migration before anything new is written:

1. Keep every writer stopped.
2. Reinstall the previous revision with
   `hermes -p PROFILE plugins install https://github.com/vice-magus-faolan/hermes-network-atlas.git --ref OLD_SHA --force`.
3. Use the retained legacy policy and store with that revision. Conversion left
   `network-atlas/config.yaml` and `network-atlas/atlas.sqlite3` in place; keep
   the converted copy too, for comparison.
4. Read back status and inventory in fresh processes before restarting writers.

After new writes, do not roll back: preserve both histories for operator
recovery. The converter does not merge them.

## Read existing knowledge

These commands do not collect, reconcile, export, initialize or migrate:

```sh
hermes -p PROFILE network-atlas status
hermes -p PROFILE network-atlas query --query-json '{"limit":10,"offset":0}'
hermes -p PROFILE network-atlas map --format markdown
```

In an interactive Hermes session for the same profile, use `/network help`,
`/network status`, `/network show DEVICE_ID`, or `/network map markdown`.
There is no slash `query` command; use the model tool or local CLI for filters.

Status shows inventory, freshness, local policy and collection history separately.
SSH permission and last inspection success do not prove present reachability.
`endpoint_count` counts recorded address/protocol/port tuples, not devices or services;
`endpoint_observation_count` includes failed and unstarted history.

### Status guidance

`status` (or `network_query` with `{"view":"status"}`) adds a read-only `guidance`
object based on the same stored snapshot and current profile policy:

- `inventory_state` distinguishes empty canonical inventory from recorded devices;
  `local_collection_state` says whether this profile has any saved collection.
  Shared knowledge can exist without local collection.
- `unapplied_local_batches` counts local LAN/SSH batches without applications,
  including scopes no longer authorized. `reconcilable_batches` suggests exact
  batch IDs only for current matching local grants. Endpoint batches are separate.
- `inspection_targets` lists currently authorized, unambiguous configured aliases,
  including aliases with no device yet. `discovery_options` lists only enabled
  network/mode pairs. These are policy-eligible suggestions, not runtime availability
  claims; actions still validate policy, mappings and bounds at invocation.
  Ambiguous aliases are omitted even when their mappings exceed `result_count`;
  that ambiguity alone does not prevent reading status.
- Each suggestion group returns at most five items (fewer under `result_count`),
  with exact `total_count` and `omitted_count`. The complete status still obeys
  `output_bytes`; insufficient space refuses instead of silently hiding detail.
- `historical_unresolved_applications` counts saved applications reporting
  unresolved identity or topology, not currently unresolved devices. With a
  shared store it counts every profile's applications, while
  `local_collection_state` beside it covers only this profile. Follow
  `evidence_query` for address identity lineage; use `view=topology` for SSH routes
  and next-hop reasons.
- `devices_without_relationships` counts devices with no supported relationships.
  Maps retain those nodes; missing links mean unknown topology, not disconnection.

Status `availability` reports, for each collection method, whether the local
executable it needs is present. Its `executable_presence`
checks whether executable `ip`, `nmap` and `ssh` files can be found on the current
PATH, without running them. `methods` reports `missing_executable` or `unverified`:
passive collection requires `ip`, legacy ping requires `nmap`, and SSH inspection
requires local `ssh`. Legacy ping is the default TCP `[80, 443]` discovery without
ICMP; enabling ICMP or changing discovery TCP ports selects `socket_ping` instead.
Socket ping and TCP/UDP endpoints need none of those executables. A missing tool
does not disable unrelated methods, and a present tool does not enable policy.

`availability.runtime` remains `unverified`: status does not execute tools, open
sockets or test socket permissions, SSH credentials/host keys, remote probes or
connectivity. Guidance carries the same caveat; it does not gate actions using
these diagnostics. No checks install tools, change policy or collect evidence.
Disabled methods and passive-only IPv6 scopes are refused before public opt-in
advice; an `allow_public` grant cannot enable them. Even an eligible method remains
subject to destination exclusions and resource bounds when explicitly invoked.

No collection grants means no collection choices, not permission to invent an alias,
change policy or run a custom scanner. An empty query or map does not trigger
collection. Use status to tell unapplied evidence from a genuinely empty store,
and see [if the map is empty](../README.md#if-the-map-is-empty) for where devices
come from. IP-only responses and TCP/UDP endpoint evidence remain separate from
canonical device identity.

To filter devices and inspect their provenance, use returned stable IDs:

```sh
hermes -p PROFILE network-atlas query --query-json '{"access_method":"ssh","limit":10}'
hermes -p PROFILE network-atlas query --query-json '{"view":"history","device_id":"DEVICE_ID","limit":10}'
```

`network_query` accepts the same JSON fields; see all seven tools in the
[README](../README.md#model-tools). Filters intersect; `name`, exact current
`address`, `device_type`, `status`, relationship filters, and literal `text` search
are also supported. Check `has_more`; request the next page with the same filters
and `limit`, increasing `offset` (for example 10 after offset 0
with limit 10). Local policy can lower pagination ceilings. Oversized entity
evidence refuses rather than hiding conflicts; use paginated history for detail.

### What needs attention

Ask what in the stored inventory needs attention, why, and which records support it.
This reads saved evidence only; it collects and changes nothing:

```sh
hermes -p PROFILE network-atlas query --query-json '{"view":"health"}'
```

Shortened synthetic output:

```json
{"as_of": "2026-10-20T12:00:00.000000Z", "stale_before": "2026-10-06T12:00:00.000000Z",
 "needs_attention": ["stale_devices", "address_conflicts", "unresolved_identities", "incomplete_coverage", "unknown_coverage"],
 "shared_history": {"device_count": 5, "device_status_counts": {"observed": 3, "stale": 1, "known": 1, "retired": 0},
   "findings": [
     {"finding": "stale_devices", "count": 1, "unit": "devices", "omitted_count": 0, "examples": [
       {"device": {"device_id": "DEVICE_ID", "canonical_name": "nas"},
        "reason": "The last direct evidence is from 2026-09-30T12:00:00.000000Z.",
        "evidence_query": {"view": "history", "device_id": "DEVICE_ID", "limit": 1, "offset": 3}}]}]},
 "collection": {"scope_count": 3, "state_counts": {"partial": 1, "never_collected": 1, "current": 1},
   "findings": [
     {"finding": "incomplete_coverage", "count": 1, "unit": "collection scopes of this profile", "examples": [
       {"collector": "ping", "scope_name": "lab", "state": "partial",
        "reason": "Some checks of the latest run did not succeed.",
        "shortfalls": [{"outcome": "timeout", "diagnostic_code": "deadline_exceeded", "check_count": 2}],
        "evidence_query": {"view": "unresolved", "batch_id": "BATCH_ID", "summary": true}}]}]}}
```

1. Read `needs_attention`. It names every finding with a count above zero.
2. For each one read `count` with its `unit`, then `meaning` and the `reason` of each
   example.
3. Pass an `evidence_query` unchanged to `query --query-json` or `network_query` to
   read the records behind an example. Cited evidence keeps its `id`, `source`,
   `confidence` and `qualified`, so observations, operator assertions and inference
   stay distinguishable.

What an `evidence_query` opens depends on the finding:

- Stale devices: the history page of the device that ends with its last direct evidence.
- Conflicts: each entry of `supporting_records` has its own query, for the history page
  of `device_id` that ends with the record `evidence_id`. The first two entries always
  disagree or belong to different devices, even when `limit` is 1 and the example shows
  only one side.
- Unresolved identities: the explanation of that record, with its candidate devices. If
  that would refuse, for example because there are more candidates than
  `limits.result_count`, the query opens the summary of the record's run instead. The
  summary counts conflicts without listing candidates; `omitted_candidate_count` in the
  example says how many are not shown.
- Collection findings: the summary of the latest run, or `view=status` when there is none.

Any `evidence_query`, also one inside `supporting_records`, is null when the configured
limits allow no answer. Atlas runs each history, explanation and run summary query
against the same stored records before offering it, so null means that this query would
refuse: for example, the record is too far beyond `limits.page_offset`, the run has more
records or candidates than `limits.observations`, or the answer or a saved receipt it
needs is larger than `limits.output_bytes`. The example still cites the record or run;
raise the limit to open it. Only `view=status`, offered for a scope without a run, is not
checked first.

Invalid stored evidence is not a limit: if the report meets it, the whole report returns an
error. If a saved reconciliation receipt is invalid, the error names its run:

```json
{"applied": false, "error": "atlas state: the saved reconciliation receipt of batch_id BATCH_ID is invalid; check that run"}
```

This can be a later run than the one an example is about, because a summary also reads the
latest receipt with the same MAC or alias. `view=unresolved` with that `batch_id` refuses in
the same way. Device and history queries do not read receipts and still answer. Atlas never
rewrites a receipt. Compare the store with a verified backup before you decide to restore
one. Without a run in the error, the cause is something else, or the run's ID is not one
that Atlas generated.

`shared_history` covers every record in the selected store, whichever profile
collected it:

| `finding` | Counts |
| --- | --- |
| `stale_devices` | Devices whose last direct evidence is older than `retention.stale_after_days`. |
| `address_conflicts` | Addresses currently assigned to several devices. |
| `field_conflicts` | Device or interface fields whose best evidence disagrees. |
| `mac_conflicts` | MAC addresses recorded on several devices. |
| `ssh_alias_conflicts` | SSH aliases that one profile maps to several devices. |
| `unresolved_identities` | MACs, addresses or inspected hosts that applied evidence could not tie to one device. |

`collection` covers only this profile. It gives each LAN or SSH scope that current policy
lets the profile collect one coverage state, from the profile's own latest run:

| `finding` | States |
| --- | --- |
| `incomplete_coverage` | `partial` and `failed`: checks went wrong or timed out; `shortfalls` counts them. |
| `unknown_coverage` | `never_collected`, `outdated` (older than `retention.stale_after_days`), `future_run` (check the clocks) and `coverage_not_recorded`. |
| None | `awaiting_reconciliation` (nothing else limits the coverage), `current` and `current_except_excluded`. |

`unapplied_runs` is counted separately from that state. It counts each of these scopes
once if its latest run is saved but not reconciled, so the findings above do not include
its evidence yet. A ping run with a timeout that was not reconciled is therefore in both
`incomplete_coverage` and `unapplied_runs`, with the state `partial` in both. The
`awaiting_reconciliation` number in `state_counts` can be lower than the `unapplied_runs`
count.

**None of these findings means that a device is offline.** Staleness is the age of a
record. A timeout can mean that nothing answered, or that something blocked the check.
Nothing here permits an action either: `view=status` lists what this profile may do now.

Only current problems count. An ended address assignment, sources that agree again and
evidence that a later run identified are history. Repeated evidence of one problem is
one entry; `observation_count` says how many records remain behind it.

`other_profile_runs` lists the latest runs that other profiles saved in a shared store.
They are never coverage for this profile. Atlas cannot see those profiles' policies, so
it does not judge their coverage.

Limits:

- `limit` (default 5) sets the examples per finding and the records inside each example,
  except that `supporting_records` has at least two entries. `offset` pages the examples
  of every finding together; continue while `has_more` is true. Counts always cover
  everything. Pages are separate reads, so repeat from offset 0 if evidence was saved in
  between.
- Findings can overlap. A misassigned alias also leaves its inspected host unresolved. Do
  not add counts together.
- Many unresolved entries are normal. An address without a MAC, or a phone with a private
  MAC, stays unresolved for good. `breakdown` counts entries seen directly or only in a
  cache, entries whose newest evidence is stale, and addresses that some device currently
  holds. The same machine can appear once by MAC and once by address.
- `ordinary_host_interface_count` counts loopback, virtual and other interfaces without a
  unique stable MAC on hosts that are themselves identified. They are not findings. If a
  run's own interfaces are recorded on several devices, its host is not identified: all
  its unresolved interface records count together as one unresolved host.
- A run that attached none of its own interfaces to a device, such as a laptop on Wi-Fi
  with a private MAC, also counts as one unresolved host. It stops counting when a run
  collected later identifies the host. That run must be reconciled and come from the same
  profile and the same network and CIDR, or SSH alias. All such later runs must name the
  same single device, and nothing may point to another one. Atlas checks every own
  interface and address of the host, in the earlier run and in every later reconciled run
  of that scope, even if a newer record has since replaced it. Such a record points to
  another device, even a retired one, if that device:
  - has that MAC now, on any network;
  - holds that address now, and evidence attached to that same assignment comes from the
    run's own scope: the same profile, network name and CIDR, or the same SSH alias; or
  - was saved as a match when the run was reconciled.

  A match alone never identifies the host. Cached neighbors of the host and ended address
  assignments do not matter here. The earlier run's interfaces then count as ordinary host
  interfaces. This changes only the count: the records stay stored and unlinked, and
  `view=unresolved` still shows their saved outcome.
- The same address on another network is normal and does not count against a host. That
  includes another network name with the same CIDR, a changed CIDR, another profile's
  network, and an address recorded with the operator's address command, which has no
  network. A ping run counts for passive runs on its network, but never for an inspected
  host: Docker's `172.17.0.1` on one machine says nothing about the next. If one assignment
  has evidence from several networks, one observation from the run's own scope is enough.
- An address reused on the same network can keep a host unresolved. For example, a laptop
  had `192.0.2.70` on the Wi-Fi network `lab` on Monday and was identified at the dock, also
  on `lab`, on Tuesday. On Wednesday a ping run of `lab` records a printer at `192.0.2.70`.
  Monday's run counts as an unresolved host again, and later clean runs do not change that.
  It is a valid outcome. Had the ping run been on `guest`, it would change nothing.
- Do not end an assignment to lower this count. Reuse is legitimate, and one assignment can
  cover several networks. Atlas never ends an old assignment by itself, so a device that
  has moved on still holds its address here. Use `end-address` only if you know that the
  device no longer has the address on any network.
- A match saved when a run was reconciled stays, even after the assignment has ended. For a
  passive run, reconciliation saves every device that held the address at that time, on any
  network. The order can therefore matter: a printer on `guest` that was recorded before
  Monday's run was reconciled keeps that run unresolved, but one recorded afterwards does
  not. Atlas does not rewrite saved outcomes.
- The usual ping run is stored as `partial`, because network and broadcast addresses are
  never checked. If nothing else is missing, its state is `current_except_excluded`,
  which is not a finding.
- Only each scope's latest run is judged. An older unapplied run is still counted by
  `unapplied_local_batches` in `view=status`.
- Conflicts between retired devices only, and fields of a retired device, are left out.
- Next hops of SSH routes, doubts about a device's links and TCP/UDP endpoint results
  are not included; `not_included` names their views.
- Work grows with stored history. Most of it is checking the offered run summaries: one for
  each scope or run shown. A summary looks up later evidence for each record of its run
  among all stored records of the same kind, so the time grows with the number of scopes
  shown, the size of their runs and the size of the store.
- `limits.operation_timeout_seconds` covers the whole report. An exceeded deadline or a
  response over `limits.output_bytes` refuses instead of returning a partial answer. A
  smaller `limit` shows fewer examples, which helps with both.
- An `evidence_query` is chosen for the records stored at that moment. Evidence added
  later can shift a history page, so compare the returned `id`, or ask again.
- No finding means that none is recorded, not that the network is healthy.

### What changed since last week

Compare stored evidence at two times across the whole inventory. This reads saved
evidence only; it collects and changes nothing:

```sh
hermes -p PROFILE network-atlas query --query-json '{"view":"changes","since":"2026-10-02T12:00:00Z","until":"2026-10-07T12:00:00Z","limit":20}'
```

`since` is required. `until` defaults to now and cannot be in the future. Both need
a timezone. The baseline is the latest applied evidence observed at or before
`since`; changes are evidence observed after it, up to and including `until`.
Shortened synthetic output for a renamed device:

```json
{"category": "device_fact", "device_id": "DEVICE_ID", "change": "changed", "field": "hostname",
 "before": [{"id": "EVIDENCE_ID", "value": "old-name", "confidence": "observed", "observed_at": "2026-09-30T12:00:00.000000Z"}],
 "after": [{"id": "EVIDENCE_ID", "value": "new-name", "confidence": "observed", "observed_at": "2026-10-05T12:00:00.000000Z"}]}
```

| `category` | Meaning |
| --- | --- |
| `device_presence` | `newly_observed`: first evidence is in the window and some is direct. `newly_recorded`: no direct evidence yet, only cached, operator or inferred. `first_direct_observation`: recorded earlier, first seen directly now. Its addresses and relationships are listed in this one entry. |
| `not_observed` | A complete ping `run` did not see a device that the `baseline_run` of the same profile and exact scope did. |
| `device_fact`, `interface_fact` | A source's latest value differs, or a source records a value for the first time. |
| `address`, `relationship` | A source's first record of an address or relationship, or an address assignment an operator ended. |

For the last two rows, `change` is `first_recorded` when nothing was recorded
before, `first_recorded_by_source` when a further source now records only what
another source already held, and `changed` otherwise.

Read `confidence`, `qualified` and `source` on every item: operator assertions and
inference are not observations. Each source is compared with itself, so repeated
values and ageing are not changes. `also_recorded_on_device_ids` names other
devices recorded at the same address; a reused address never merges devices.
`baseline_basis: address_reply_only` means the baseline reply did not identify the
device, but came from an address where direct evidence had already placed it and
whose assignment was still open when the reply was observed.

**Missing evidence is never reported as offline or deleted.** Check `baseline` and
`coverage` before concluding that nothing changed. Each coverage row pairs one
profile, collector and exact scope:

- `comparable`: complete applied runs exist on both sides. Only `ping` runs can
  support `not_observed`.
- `no_usable_baseline_run`: no complete applied run ended by `since`, for example
  after the scope's CIDR changed. First evidence may not be a change.
- `no_usable_window_run`: runs were partial, failed, unapplied, or started before
  `since`. The counts beside `selected_run` say which.
- `not_checked_in_window`: no run ended inside the window.

`selected_run` is the latest usable run on that side, or the latest run if none is
usable. `not_observed_without_baseline_sighting` counts devices the window run
missed but the baseline run had not seen either; they are not listed.

Limits:

- Only the two ends are compared. A value that changed and changed back is not
  listed; use `view=history` for one device.
- Relationships that later evidence no longer supports are not listed as removed.
  Use `view=topology` for current support. TCP/UDP endpoint results and unidentified
  responses have their own views.
- Evidence counts only once its run is applied, and is placed by when it was
  observed. A run applied after an earlier report's `until` is missing from that
  report and part of the baseline in the next. A nonzero `late_applied_count` flags
  this: repeat with an earlier `since`.
- `limit` pages both `changes` and `coverage`, and caps the evidence shown per entry;
  `*_omitted_count` gives the rest. Follow `next_query` unchanged until it is null.
  It repeats the resolved `until`, so evidence recorded after that time does not
  shift pages. Its `evidence_version` detects evidence for the window that was saved
  between pages: the next page is then refused with an `evidence_version:` error.
  Discard the earlier pages and repeat from offset 0 without `evidence_version`.
  Raising `offset` by hand without it skips this check.
- `next_query` writes `since` and `until` as in `window`. If that form is longer than
  `limits.input_chars`, it repeats your own text, or a defaulted `until` without
  trailing zeros. The instants are always exact, never rounded.
- If `next_query` is null while `has_more` is true, the pages read so far are
  incomplete and `next_query_unavailable` names the limit that stopped them:
  - `limits.page_offset`: the next page is beyond it. Repeat from offset 0 with a
    larger `limit` or a narrower window.
  - `limits.input_chars`: the exact `until` or `evidence_version` is too long for it,
    such as a defaulted `until` with a fraction of a second. Repeat from offset 0. To
    keep the same window, copy `since` and `until` from `window` and raise
    `limits.input_chars` to fit both the exact `until` and `evidence_version`; times
    in `window` are 27 characters. A larger `limit` helps only if all `changes` and
    `coverage` then fit one page, and it cannot exceed `limits.result_count`. If only
    `until` is too long, an explicit whole-second time that fits also works, but it
    changes the window.
- The comparison reads all applied evidence up to `until`, so work grows with
  history. More than `limits.observations` changes in total, including `not_observed`
  entries, a response over `output_bytes`, or an exceeded operation deadline refuses
  instead of returning a partial answer.

### Responses without identified devices

An empty device list is not an empty network. Read unidentified responses without
assigning them to an IP's former owner:

```sh
hermes -p PROFILE network-atlas query --query-json '{"view":"unresolved","limit":10,"offset":0}'
hermes -p PROFILE network-atlas query --query-json '{"view":"unresolved","batch_id":"BATCH_ID","limit":10}'
hermes -p PROFILE network-atlas query --query-json '{"view":"unresolved","batch_id":"BATCH_ID","summary":true}'
```

Check `identity_state`, `historical_responder_evidence`, freshness and coverage.
Originals remain listed after resolution; retained totals are not current failure
counts. The batch summary separates current uncertainty from resolved/supporting
history and points to complete detail pagination. See [unresolved evidence](unresolved-evidence.md).

To ask which device one of these observations could belong to, copy its `id`:

```sh
hermes -p PROFILE network-atlas query --query-json '{"view":"unresolved","evidence_id":"EVIDENCE_ID"}'
```

1. Read `identification.status`. Only `established` is a recorded link; every entry
   in `candidates` is inference.
2. Compare each candidate's `supports` and `contradictions`, then `missing`. Both cite
   stored evidence IDs.
3. Read `address_context` as background only. It samples evidence attached to stored
   assignments of the same address on another network, or without a recorded network.
   None of it counts for or against a device. It and its `omitted_count` leave out
   sightings attached to no assignment, such as unreconciled ones.
4. Take the first of `next_actions` that you agree with:
   - `reconcile_batch`: run
     `hermes -p PROFILE network-atlas reconcile --batch-id BATCH_ID`, then repeat the
     query.
   - `review_inspection_access`: read the device's current SSH aliases with
     `hermes -p PROFILE network-atlas query --query-json '{"device_id":"DEVICE_ID"}'`.
     This inspects nothing. Before any separate inspection, repeat this query and verify
     outside Atlas which host the authorized alias reaches now. Pass that alias to
     `inspect`, not the device ID: the ID selects another host if policy authorizes an
     alias with the same spelling.
   - `review_address_assignments`: compare the devices holding the address. Do not end
     an assignment because of the conflict; it can also cover other networks, and
     `address_context` cannot rule that out.
   - `leave_unresolved`: do nothing. That is a normal result for an address without a
     MAC or a phone using a private MAC.

   A lookup that stored records already make too large is not suggested. `view=history`
   still shows that device's past observations, but does not replace its current record
   or its access list.

   No answer suggests a collection: `discover` takes only a network name, which may have
   a different CIDR by then. The steps below are only for an unresolved network
   observation that has an address and no MAC: `batch.scope_kind` is `network`,
   `subject_anchor.kind` is `unresolved` and its own `address` is not null. Evidence with
   a universal MAC could add address support to it. The steps do not cover SSH evidence,
   private MACs, or the name or state of a local interface without a MAC, even if another
   row has its address; leave those names and states unresolved. Before collecting any
   such evidence:
   - Check that `batch.local_policy_context` is `true`. If it is `false`, evidence
     collected under your current profile cannot add that support, even with the same
     network name and CIDR. Seeing a shared observation grants no authority. Leave it
     unresolved, or ask the operator of the profile that collected it.
   - Check that the name's `cidr` in `configured_scopes` (`view=status`) equals the
     observation's `batch.scope_value` and that the name still means the same place.

   New evidence adds no support until its batch is reconciled, which changes the
   inventory. If you choose to do that, repeat the query afterwards.

An address-only reply stays unlinked for good. An SSH inspection result can still
resolve later, through its alias in the profile that inspected it. A profile sharing
the store sees that profile's alias association, not its own.

The query changes nothing and collects nothing. See
[which device could this be](unresolved-evidence.md#which-device-could-this-be)
for every status, a supported and an unresolved example, and the limits.

TCP/UDP endpoint history is another separate read-only view:

```sh
hermes -p PROFILE network-atlas query --query-json '{"view":"endpoints","limit":20,"offset":0}'
```

Filter endpoints with exact `address` or `batch_id` as needed. `open` means a
historical TCP connect or validated empty UDP reply; `closed` means TCP refusal
or post-send UDP kernel-reported rejection. Read `protocol`, `probe_method` and
`diagnostic_code`: UDP is transport-only evidence, not QUIC/local discovery or
authenticated service identity. Local UDP send success and silence do not qualify.
`no_response`, `unavailable` and `not_started` are not offline verdicts. Rows carry
no device identity or SSH access; see [endpoint history](endpoint-checks.md#read-historical-evidence).

### What connects to a device, and what depends on it

Before you unplug, move or replace a device, read what is recorded about its direct
links. First find its ID. Names and hostnames can repeat, so look at every match:

```sh
hermes -p PROFILE network-atlas query --query-json '{"name":"nas"}'
hermes -p PROFILE network-atlas query --query-json '{"view":"connections","device_id":"DEVICE_ID","limit":20}'
```

The view accepts only `device_id`, `limit` and `offset`. It never chooses a device by
name. It reads stored records only; it collects and changes nothing. Shortened synthetic
output for a storage server with one virtual machine and a gateway:

```json
{"summary": {"connection_count": 2, "incoming_count": 1, "outgoing_count": 1, "withdrawn_connection_count": 0,
   "dependent_device_counts": {"hosting": 1, "configured_routing": 0},
   "depends_on_device_counts": {"hosting": 0, "configured_routing": 1}},
 "connections": [
   {"relationship_type": "hosted_on", "direction": "incoming", "basis": "operator_assertion",
    "dependency": {"scope": "hosting", "direction": "peer_depends_on_device"},
    "peer": {"device_id": "GUEST_ID", "label_shared": false},
    "interface": null, "peer_interface": null, "uncertainty": ["interface_not_recorded"]},
   {"relationship_type": "routes_via", "direction": "outgoing", "basis": "inference",
    "dependency": {"scope": "configured_routing", "direction": "device_depends_on_peer"},
    "peer": {"device_id": "GATEWAY_ID", "label_shared": false},
    "interface": {"interface_id": "INTERFACE_ID", "addresses": [{"address": "192.0.2.10"}]},
    "peer_interface": {"interface_id": "GATEWAY_INTERFACE_ID", "addresses": [{"address": "192.0.2.1"}]},
    "uncertainty": ["inferred"]}]}
```

1. Read `connections` with `peer_depends_on_device` first; they are listed first.
   `incoming` means the peer is the recorded source of the link, `outgoing` that the
   selected device is.
2. Check `basis` and `evidence`. `operator_assertion` is what someone recorded,
   `inference` is a model's explained guess or a next hop Atlas derived from collected
   routes, and `direct_observation` is qualified direct evidence of the link itself.
   Atlas's own collectors never produce that last one.
3. Check every code in `uncertainty`; `meanings` explains those that occur.
4. `interface` and `peer_interface` give the recorded interfaces with their current
   addresses. `null` means the link does not say which interface it uses. Atlas does not
   guess one from an address.
5. `interfaces` lists the device's own interfaces, including those without a link.

Only two relationship types establish a dependency, and in both the source depends on
the target:

| `scope` | From | Meaning |
| --- | --- | --- |
| `hosting` | `hosted_on` | The dependent is recorded as running on the other device. |
| `configured_routing` | `routes_via` | The dependent's recorded routing uses the other device as next hop. Another path may exist. |

A `routes_via` link is logical, not a cable. `physical`, `virtual`, `parent`,
`bridge_member` and `unknown` links have `dependency: null`: Atlas defines no dependency
direction for them. A shared subnet, a reply or a successful check never adds a link or a
dependency.

Limits:

- An empty answer means that nothing is recorded, not that nothing is connected or
  affected. Links are direct only. To follow a chain, query the peer's `device_id`.
- `withdrawn_connection_count` counts distinct links that inspections once supported and
  the current evidence does not. They are not listed as connections. Follow
  `history_query` for their evidence and `view=topology` for the reasons.
- Assertions are never withdrawn. A virtual machine that moved keeps its old
  `hosted_on` link, shown as `several_hosts_recorded`; query that device to see all its
  hosts.
- `route_support_withdrawn` marks a link that collected routes once supported and no
  longer do, whatever its `basis`. It compares the recorded endpoints, including
  interfaces, across inspections. `currently_supported` on a cited route record covers
  only that one inspection, so it can be `false` while a newer one supports the link.
- `label_shared` compares current names and hostnames exactly, including case.
- `limit` and `offset` page `connections` and `interfaces` together; continue while
  `has_more` is true. `summary` always covers the whole device. Pages are separate reads,
  so repeat from offset 0 if evidence was saved in between.
- More links than `limits.observations`, more current addresses on one interface than
  `limits.result_count`, a response over `limits.output_bytes` or an exceeded deadline
  refuses instead of leaving something out. A smaller `limit` helps with the byte limit.
- Profiles sharing the store see the same links. That grants no collection or SSH access.

### Explain logical next hops

After authorized SSH inspection and reconciliation, use:

```sh
hermes -p PROFILE network-atlas query --query-json '{"view":"topology","batch_id":"BATCH_ID","limit":10,"offset":0}'
hermes -p PROFILE network-atlas query --query-json '{"relationship":"routes_via"}'
hermes -p PROFILE network-atlas map --format markdown
```

The first command also works before application or without an identified peer.
Check origin/profile, timestamp, confidence, `resolution.reason` and pagination.
Inferred configured next hops require same-host route/cache evidence and an
already unambiguously identified peer; unknown/stale/conflicting support stays
queryable without an edge. Maps and relationship queries use the same current
support, not an old application's successful receipt. These are logical routing
claims, not cabling or live reachability. See the complete
[eligibility and retention rules](authorized-ssh-inspection.md#logical-topology).

### Interpret results before acting

- Direct observations, operator assertions, and explained inference remain separate.
  An IP or hostname alone never merges identities; conflicts stay visible.
- `stale` is age-based, not a failed probe. Never-seen operator records remain
  known with unknown reachability; rediscovery does not undo retirement.
- Passive tables are cached and partial. Failed or incomplete work cannot assert
  scope absence. Complete ping coverage means only "not observed in that run",
  not deleted or offline. Fresh history still does not prove reachability now.
- Status `probe_summary` covers the entire last batch, even when `probes` is only
  a sample. Check `returned_count`, `omitted_count`, and `omitted_failure_count`.
  Status has no probe pagination; device history is not batch-probe detail.
  See [Atlas Core status fields](atlas-core.md#read-only-query-and-maps).
- Maps retain isolated, stale and uncertain nodes. Missing edges mean unknown
  topology, not disconnection. Maps do not refresh or enumerate services.

## Explicit collection and reconciliation

Select a network and mode enabled in current local policy. Discovery writes an
immutable batch; reconcile applies it to inventory, then map reads the result:

```sh
hermes -p PROFILE network-atlas discover --network home --mode passive
hermes -p PROFILE network-atlas reconcile --batch-id BATCH_ID
hermes -p PROFILE network-atlas map --format markdown
```

Replace BATCH_ID with discovery's returned `batch_id`; inspect its completion and
outcomes before applying it. Passive collection requires installed iproute2 and
reads cached neighbors; an empty or partial cache is not a LAN census.

For active discovery, first configure `discovery.ping: true` and the desired
methods using the [host-discovery policy](host-discovery-policy.md), then use
`discover --network home --mode ping`. For SSH, configure the alias as above,
then collect and apply the returned batch:

```sh
hermes -p PROFILE network-atlas inspect --target lab-a
hermes -p PROFILE network-atlas reconcile --batch-id BATCH_ID
hermes -p PROFILE network-atlas query --query-json '{"device_id":"DEVICE_ID"}'
hermes -p PROFILE network-atlas map --format markdown
```

Inspect accepts a configured alias or uniquely mapped stable device ID, never
commands, SSH options or arbitrary destinations. An authorized alias does not need
a pre-existing device: reconciliation can create one from its successful inspection.
Use inspection's BATCH_ID, then the returned DEVICE_ID to read hostname, OS,
owned interfaces, addresses and provenance. Reconcile accepts eligible local
LAN or SSH batches. Exact-ID retries return the saved result without duplicate
events. Failed or partial batches contribute valid positives, not scope absence.
Slash equivalents are `/network discover home passive`, `/network inspect lab-a`,
and `/network reconcile BATCH_ID`.

TCP/UDP endpoint checking instead performs collection, persistence, projection, and
readback through one operation under its separate `endpoints` grant:

```sh
hermes -p PROFILE network-atlas check-endpoints home
hermes -p PROFILE network-atlas resume-endpoints BATCH_ID
```

If `persisted=true` but `queryable=false`, save the ID and resume instead of
rescanning. Resume never recollects. Read `completion` separately from `persisted`,
`applied`, `projected` and `queryable`. Endpoint batches do not use reconciliation
or create devices, aliases or topology. To make further bounded progress after a
timeout, use `preview-endpoints BATCH_ID`, then explicitly `continue-endpoints BATCH_ID`.
Continue makes new TCP/UDP traffic only for still-unattempted tuples and returns a new
linked batch; preview that successor to inspect progress. This is different from
no-contact resume. See [continuation and interruption](endpoint-checks.md#continue-unfinished-work--new-traffic).

### Dependencies and transport effects

Legacy ping requires installed Nmap. Opt-in ICMP and nondefault-port socket
collection need no Nmap or ping helper. Linux ICMP datagrams require existing
permission; there is no raw-socket fallback, privilege change or automatic install.
Unavailable ICMP does not erase valid TCP evidence. See
[LAN collection](local-discovery.md) and [host-discovery limits](host-discovery-policy.md).

Collection has effects on the network and trusts local SSH configuration.
TCP connects can consume connection slots and generate logs, UDP checks send one
empty datagram per selected port, and ProxyJump, ProxyCommand or Match exec in
your SSH config can run local commands. TCP port 4403 and UDP ports 7, 19 and
4403 are always refused. Read [security boundaries](../SECURITY.md) before
enabling active, endpoint or SSH collection; it lists every effect and trust
assumption. For SSH options and probes see
[SSH transport and trust](authorized-ssh-inspection.md).

## Operator assertions and exports — explicit writes

For operator-supplied knowledge, use the trusted local CLI, not a model tool:

```sh
hermes -p PROFILE network-atlas create --name "Workstation"
hermes -p PROFILE network-atlas update --device-id DEVICE_ID --field description --value-json '"Operator assertion"'
hermes -p PROFILE network-atlas update --device-id DEVICE_ID --field ssh_alias --value-json '"lab-a"'
hermes -p PROFILE network-atlas update --device-id DEVICE_ID --field retired --value-json true
```

Use the returned device ID. Alias association requires current inspection
permission, never grants it. Retirement preserves history; use `false` to reactivate.
`/network update` refuses; use the local CLI for operator facts. Model
`network_update` persists explained inference only, never operator assertions or
retirement. `validate-update` only validates, with `applied=false` and
`persisted=false`. See [manual seeding](atlas-core.md#operator-updates-and-manual-seeding).

To export both generated map files:

```sh
hermes -p PROFILE network-atlas map --format mermaid --export
```

This writes profile-local `exports/network_map.md` and `network_map.mmd` beneath
`network-atlas`, even with a shared database. If interrupted between replacements,
regenerate both from SQLite; they are not a cross-file atomic snapshot.
An `export: symlink destination refused` error means one of these fixed paths is
a symlink. Restore regular generated-file destinations without modifying the
symlink targets or database, then retry. Symlink-destination refusals retain a
`map_export_requested` audit event but no `map_exported` completion event.

## Stop, uninstall and clean reset

Stopping collection, removing plugin code and erasing inventory are different
operations. Atlas has no background collector of its own. None of the steps below
authorizes stopping another user's processes or deleting a shared store.

### Stop collection offline

1. Stop issuing collection actions. Finish or cancel in-flight Atlas work and stop
   affected sessions/workers/gateways using your normal operator procedure. Include
   every writer to a shared database; a config change cannot cancel running work
   or revoke an already loaded worker snapshot.
2. **Before changing settings**, record privately:

   ```sh
   hermes profile show PROFILE
   hermes -p PROFILE network-atlas status
   ```

   Read `database_binding.profile_home` and `database_binding.database_path` from
   local status, not an assumed default. Set ATLAS_HOME and ATLAS_DB below to those
   exact absolute paths. Privately inspect the native policy with
   `hermes -p PROFILE config get plugins.entries.network-atlas.settings.policy`.
   Set ATLAS_BINDING to its validated absolute `.sqlite3` store binding, preserving
   that spelling even if it is a symlink to a differently named file. Without an
   explicit binding, use the resolved managed `plugin-data/network-atlas` directory
   plus `atlas.sqlite3`. Verify ATLAS_BINDING resolves to ATLAS_DB; use the binding
   in config and the resolved target for inventory, ownership and backups.
   Set BACKUP to a new private directory outside the profile
   and all reset targets. If an earlier `{}` stop already causes `legacy store
   present`, or removal forgot the binding, use
   [Recover the selected binding](#recover-the-selected-binding) below. Do not
   restore the old full-grant config or rerun `convert-legacy`: conversion can
   restore old grants. Preserve the current native config, then replace the policy
   with only that store binding:

   ```sh
   ATLAS_HOME=/absolute/selected/profile-home
   ATLAS_BINDING=/absolute/configured/atlas.sqlite3
   ATLAS_DB=/absolute/selected/database-file
   BACKUP=/absolute/private/atlas-backup-UNIQUE
   umask 077
   mkdir "$BACKUP" &&
   cp "$ATLAS_HOME/config.yaml" "$BACKUP/config.yaml" &&
   hermes -p PROFILE config set plugins.entries.network-atlas.settings.policy \
     "$(python3 -c 'import json, sys; print(json.dumps({"store": {"shared_sqlite_path": sys.argv[1]}}))' "$ATLAS_BINDING")" &&
   hermes -p PROFILE network-atlas status
   ```

   Use the native **replacing** config CLI, not the merging Desktop settings writer
   or `ctx.set_config`: merging can retain grants. Plain `cp` under `umask 077`
   creates a 0600 backup even when the original is 0644; do not use `cp -p`.
   In the fresh status,
   `configured_networks` and `authorized_for_atlas_ssh_inspection` must both be empty.
   This needs no network or dependency resync, leaves the plugin available for
   reads, and retains stored history. Investigate a failed write or unexpected
   grants rather than assuming collection stopped.

   The binding-only policy retains ATLAS_DB through ATLAS_BINDING for reads and
   backup, including after conversion. Conversion leaves the legacy database in place;
   removing `store.shared_sqlite_path` with `{}` then makes status report a missing binding
   instead of reporting no grants. **Do not rerun conversion as stop recovery.**
   Repeat the binding-only replacement above, with a new BACKUP, to repair that
   state or verify an already-stopped profile. Stored history grants no authority.
   Removing a custom/shared binding is a separate deliberate detachment, not a stop
   requirement or evidence that the previously selected store was erased.

### Recover the selected binding

Use the privately recorded binding or inspect the saved native config without
restoring it; a saved native selection takes precedence over legacy inputs.
First establish whether this profile was already converted. For a confirmed
never-converted legacy profile, use [first migration](#convert-legacy-policy-and-storage)
instead; binding-only recovery does not copy its legacy inventory. If history is
uncertain, stop and inspect private records/backups. An absent managed file is not
proof of first use: a converted store may have been deleted or its disk unmounted.
Keep the accepted configuration spelling (ATLAS_BINDING) distinct from the
resolved database target (ATLAS_DB). Missing handwritten notes alone need not block
recovery of a converted profile: if the legacy inputs are unchanged, conversion's selection is
deterministic. Privately inspect `network-atlas/config.yaml` beneath the resolved
ATLAS_HOME. If its `store.shared_sqlite_path` is present, it must be a validated
absolute path ending in `.sqlite3`; preserve that literal value as ATLAS_BINDING.
Resolve filesystem symlinks in it to establish ATLAS_DB. For example,
`/owned/atlas.sqlite3` pointing to `/owned/inventory.db` remains a valid binding;
putting the resolved `inventory.db` in config would fail the `.sqlite3` requirement.
Treat the value as a literal path: do not expand `~` or environment variables;
relative paths are rejected. If the key is absent (including when the legacy
config is absent), resolve ATLAS_HOME's `plugin-data/network-atlas` directory,
including any directory symlinks, then append `atlas.sqlite3` for ATLAS_BINDING.
Resolve that full path for ATLAS_DB as well. That is the managed
conversion destination, not the retained legacy `network-atlas/atlas.sqlite3`.

This derives a candidate path only, not proof of conversion or retained inventory.
**Before replacing policy or enabling**, require that ATLAS_BINDING resolves to
the established ATLAS_DB and that ATLAS_DB is an existing regular SQLite file.
Inspect it read-only using your existing private SQLite/backup procedure and
compare expected stable device IDs, saved batches and history with private records
or a verified backup. A directory, dangling symlink, zero-byte file or unrelated
healthy empty database is not recovered inventory. File existence or SQLite
integrity alone is insufficient. Do not create a database to make this check pass.
If the file is absent/deleted or the expected history cannot be established, keep
workers stopped and preserve originals/backups for operator recovery; do not bind
a new default, replay conversion as repair, or declare healthy zero-device status
to be success. Do not execute conversion or import legacy grants.
If the legacy inputs, symlinks or later native store selection changed, establish
the actual selected binding from saved native config/backup or other private
records instead. Stop if it remains uncertain; do not guess a new store or move
shared data. Verify ATLAS_BINDING resolves to the established ATLAS_DB, then use
only ATLAS_BINDING in the binding-only replacement, never the old grants.

### Back up retained data before removal or reset

Keep all writers stopped and close all readers/connections until backup and any
reset finish. Protect BACKUP and its files as carefully as the original
config/history. Confirm path ownership,
symlinks, hard links and other users before changing files; distinct path strings
do not prove independent storage. Exports can also be redirected or shared by
filesystem links. If ownership or use is uncertain, retain the files and stop.

For an existing ATLAS_DB, Python's standard SQLite backup API creates a complete
standalone copy, including committed WAL data. Run this only with a new backup
filename; it refuses to overwrite one. An absent database needs no SQLite backup.

```sh
python3 - "$ATLAS_DB" "$BACKUP/atlas.sqlite3" <<'PY'
from contextlib import closing
from pathlib import Path
import os
import sqlite3
import sys

source_path, backup_path = map(Path, sys.argv[1:])
with closing(sqlite3.connect(source_path.as_uri() + "?mode=ro", uri=True)) as source:
    fd = os.open(backup_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with closing(sqlite3.connect(backup_path)) as backup:
        source.backup(backup)
        if backup.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise RuntimeError("Backup integrity check failed; retain the original")
PY
```

Also copy any existing regular `network-atlas/exports/network_map.md` and
`network_map.mmd` beneath ATLAS_HOME into a private `exports/` directory in BACKUP.
Save any older owned legacy config/database and their SQLite sidecars separately,
without overwriting this backup. Verify the backup opens and retains expected
device IDs and history before touching originals; `integrity_check` alone does
not establish that you selected the right store. Exports are useful copies, not
a replacement for SQLite history. Never copy only the main file of an active
WAL database, discard a WAL to make a store open, or overwrite a good backup after
a failed attempt.

### Disable or uninstall

After the offline stop and backup, choose one native operation:

```sh
hermes -p PROFILE plugins disable network-atlas
# Or remove the installed plugin code:
hermes -p PROFILE plugins remove network-atlas
hermes -p PROFILE plugins list
```

In every tested Hermes release, from 0.21.7 through 1.0.7, disable keeps the
Atlas settings, including the database binding. Remove deletes the installed
plugin code and its config entry, including that binding. Neither erases
inventory or exports. Disable can need network access, because Hermes resolves
the remaining plugins' dependencies when it changes the selection. Remove only
deletes the code and rewrites the config; CI runs it offline on every pin.
Neither is the offline stop: use the [replacing-policy stop](#stop-collection-offline)
first. After disable, privately inspect the actual native config:

```sh
hermes -p PROFILE config get plugins.entries.network-atlas.settings.policy
```

Require exactly the binding-only policy set above (no network or SSH grants), not
merely a disabled listing. If grants remain, repeat the offline replacing stop and
verify the saved config before any enable. Do not delete a converted profile's
binding just to make the entry absent. After remove, verify its config entry is
absent; inspect the saved native file if the config command reports a missing key.
Before any enable or reinstall, follow the retained-data procedure below, or
complete an intentional empty reset first. Restoring an old entry restores grants.

While offline, use the replacing-policy stop, not repeated disable attempts.
After any failure, inspect the actual native selection, config and retained files.
Follow native session/restart hints; a successful command is not proof that an
old loaded session or in-flight operation has stopped. No live restart is implied.

### Re-enable or reinstall with retained data

This is for an **already-converted** profile, not every profile with retained
Atlas files. A confirmed never-converted legacy profile follows
[first migration](#convert-legacy-policy-and-storage), even after reinstall.
Uncertain conversion history or missing/deleted selected data requires private
records/backup inspection, not a new empty binding.

Keep workers stopped and retain the selected/shared database, legacy files,
exports and private backups. If disabled but still installed, no reinstall is
needed. If removed, first install the reviewed revision **without enabling**:

```sh
hermes -p PROFILE plugins install https://github.com/vice-magus-faolan/hermes-network-atlas.git --ref COMMIT_SHA --no-enable
```

Removal forgot the binding. **Before enabling**, establish ATLAS_BINDING and ATLAS_DB using
[Recover the selected binding](#recover-the-selected-binding), including the
read-only expected-history check on the actual existing file. Only then replace
the complete policy with that binding, even if the new entry looks empty. The
file check below prevents an absent destination from becoming a replacement;
it does not replace the expected-history check:

```sh
ATLAS_BINDING=/absolute/configured/atlas.sqlite3
ATLAS_DB=/absolute/selected/database-file
test -f "$ATLAS_DB" &&
test "$ATLAS_BINDING" -ef "$ATLAS_DB" &&
hermes -p PROFILE config set plugins.entries.network-atlas.settings.policy \
  "$(python3 -c 'import json, sys; print(json.dumps({"store": {"shared_sqlite_path": sys.argv[1]}}))' "$ATLAS_BINDING")" &&
hermes -p PROFILE config get plugins.entries.network-atlas.settings.policy
```

Require exactly the intended validated binding spelling, resolving to ATLAS_DB,
and no network or SSH grants in that readback.
**Do not reconvert, accept legacy policy import, or restore the old full-grant
config**: those can bring back revoked grants. If already enabled with a missing
binding, keep workers stopped and apply this same replacing config command, not
conversion. Don't run `convert-legacy` from a revision older than
`--accept-legacy-policy`. Older revisions convert without asking.

Only after verifying the binding-only policy, enable and read back in fresh
processes:

```sh
hermes -p PROFILE plugins enable network-atlas
hermes -p PROFILE network-atlas status
hermes -p PROFILE network-atlas query --query-json '{"limit":10}'
```

Require the intended `database_binding` and empty `configured_networks` and
`authorized_for_atlas_ssh_inspection` before starting workers. Require the expected
retained IDs/history through query (paginate as needed), not merely successful
status or zero inventory. A mismatch means stop and preserve both stores, not
create new inventory or reconvert to force a match. These config commands
work offline, but installation and enable's dependency resync may need network.

### Intentional clean reset and readback

Only proceed after the verified backup, with all writers/readers closed and the
exact targets confirmed **exclusively yours**. There is no Atlas reset command.

- Resolve ATLAS_HOME and ATLAS_DB first. If ATLAS_DB is outside resolved ATLAS_HOME,
  treat it as shared and **leave it untouched**, even if its filename looks like a
  default store. A native clone can inherit an absolute binding into its source
  profile's home. Being inside ATLAS_HOME is not proof of isolation: check links,
  other profiles/users and in-flight work too.
- For a confirmed owned unshared store inside ATLAS_HOME, remove or privately
  quarantine the recorded ATLAS_DB and any adjacent `ATLAS_DB-wal`, `ATLAS_DB-shm`,
  `ATLAS_DB-journal`. These suffixes
  append to the full filename (for example `atlas.sqlite3-wal`). Handle the set
  only after closing all connections; never move/delete an in-use SQLite store.
- If ATLAS_DB was custom, inspect the default `plugin-data/network-atlas/atlas.sqlite3`
  beneath ATLAS_HOME as well. An earlier default inventory can become active when
  the binding is removed. Back up each owned populated store separately, using
  distinct backup names, before resetting it; stop if any target is shared/unknown.
- Remove/quarantine the two generated export files listed above. Inspect other
  files individually; do not recursively delete a profile, `plugin-data/`, a shared
  directory or BACKUP. Preserve unrelated plugin and foreign-profile data.
- If the selected store is shared, **do not delete it**. Leave other users' history
  intact. A binding-only stop safely keeps it readable without collection authority.
  To detach, first retain any legacy files as described below, then replace with `{}`
  and inspect this profile's default store: it may contain earlier inventory.
  Detachment gives an empty active selection only when that default is empty;
  it is not erasure of shared data. Never relocate a parent's store to reset a clone.
- For a fully empty profile, also inventory and privately relocate any exclusively
  owned legacy `network-atlas/atlas.sqlite3` plus sidecars and
  `network-atlas/config.yaml`, and other known retained Atlas copies. A legacy DB
  left in place causes missing-binding refusal instead of an empty read. Do not
  rerun conversion or restore the old binding/config on reinstall. Shared/unknown
  originals and backups are retained intentionally, not claimed erased.

Before re-enabling writers, check the recorded old store and exports are absent
from their active paths (and not dangling links), not merely that status succeeds.
For this intentional empty reset only, retain legacy files outside active paths
before removing an old binding, then verify the native config has no collection
grants. If the plugin remains enabled, use fresh processes. If disabled but still
installed, run only `hermes -p PROFILE plugins enable network-atlas`; no reinstall
is needed. If removed, install the reviewed revision with `--no-enable`, verify
the config has no grants, then enable. Do not use this empty-reset path for retained
data: use the binding-only pre-enable recovery above instead. Before re-enabling
writers run:

```sh
hermes -p PROFILE network-atlas status
hermes -p PROFILE network-atlas query --query-json '{"limit":10}'
hermes -p PROFILE network-atlas map --format markdown
```

Confirm the intended `database_binding`, no grants, `known_devices: 0`,
`last_collection: null`, no endpoint history, an empty device list with
`has_more: false`, and no generated exports. An absent selected database should
remain absent after these reads; native managed directories may still be created.
These empty-reset checks do not apply to a stop that intentionally retains inventory
through its binding-only policy; that case must show no grants, not zero history.
An empty device list alone can hide saved evidence. Keep backups/retired copies
outside active paths; reinstall does not erase them or ask before using a database
still at its selected path. Restoring an old config can reattach history **and
restore collection authority**: recovery is a separate deliberate operator action.

## Troubleshooting and data care

Application errors name the responsible field or policy setting without echoing
its value. Correct that field in the request or the selected profile's policy.
CLI JSON errors distinguish `query-json` from `value-json`; an inspection `target`
error refers to the requested SSH alias or device ID, not a separate update field.
`limits.observations` refusals mean the selected scope/methods or fixed SSH probes
cannot fit the record budget; reduce collection scope/methods or restore a
sufficient budget within the hard ceiling before retrying.
`store`, `local I/O`, and `atlas state or bounds` errors instead indicate local
availability, schema, evidence or limit problems; changing a target does not
repair them. Raw exception text, SQL and transport stderr are not returned.
Transport failures remain per-probe outcomes/diagnostics, not invalid arguments.
For endpoint failures, keep the returned `batch_id`, `stage` and persistence flags;
resume a saved batch after repairing the reported category, rather than rescanning.

- Command unavailable: confirm PROFILE, supported Hermes version and
  `plugins show network-atlas`. Atlas domain errors normally leave the command
  registered; inspect native plugin-load diagnostics, then retry
  `network-atlas --help` in a fresh CLI process.
- Policy refusal: check the selected profile's Atlas config, not the inventory.
  Correct the reported keys, types or noncanonical scopes. Read-only queries need
  no collection grants. Output refusal means the response exceeds `limits`;
  request a smaller page or restore sufficient limits within the hard ceilings.
- No devices: devices come only from universal MACs, operator `create` and
  reconciled SSH inspection. Read `unresolved` and `endpoints` history before
  concluding no evidence exists; see [if the map is empty](../README.md#if-the-map-is-empty).
  Query and map never trigger a refresh as recovery.
- Incomplete collection: inspect per-method diagnostics and whole-batch coverage.
  Timeouts leave reachability unknown; unavailable ICMP can reflect existing OS
  permissions. Reduce the configured scope or enabled methods if work cannot fit
  the budget. Endpoint recovery uses its stored ID rather than another scan.
- Store or version failure: preserve the database and use a compatible Atlas version;
  make a consistent backup before changing versions. Reads work on any store from
  schema 1 to 6. Writes, including collection, need schema 6 and refuse before
  collection on schema 1 to 5. The explicit local `upgrade-store --writers-stopped`
  command upgrades to 6 in one transaction. Older revisions cannot open a schema 6
  store. See [upgrade compatibility](endpoint-checks.md#sharing-and-upgrades).

Older readers may also reject additive configuration keys or `not_started` probe
outcomes. Update shared-store readers before using new features; historical
batches are not rewritten to fit an older reader.

Keep policy, database, WAL, audit history, exports, and backups private. Use a
consistent SQLite backup before upgrades; copying only an active WAL-mode database
file can omit committed data. Never attach live stores, policy, private exports,
keys, passwords, or tokens to public issues. SQLite and file modes do not isolate
same-UID processes. See [CONTRIBUTING.md](../CONTRIBUTING.md) for isolated tests.
