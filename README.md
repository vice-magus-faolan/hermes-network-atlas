# Network Atlas

Durable network knowledge for Hermes: devices, interfaces, addresses, relations,
and historical evidence in profile-aware SQLite. Query what is already known,
render Markdown or Mermaid maps, or explicitly collect bounded LAN, TCP/UDP endpoint,
and configured SSH observations. Atlas observes and remembers; it does not
administer infrastructure. No external database or background service is needed.

## Requirements and installation

Requires stock Hermes **>=0.21.7** and its supported Python runtime (>=3.11).
As of 2026-12-19, CI tests stock Hermes v0.21.7 (manifest minimum), v0.22.5,
v0.23.6 and v1.0.7 (latest stable release checked that date) on Linux x86_64,
each pinned to its full upstream commit, so Hermes 0.23 and 1.0 are expected to
work. The manifest follows Hermes's additive plugin contract without an upper
bound. Releases between and after those pins are admitted but not individually
verified. The exact pin commits are listed in
[CONTRIBUTING.md](CONTRIBUTING.md#reproduce-verification-with-docker).

Replace PROFILE with your existing profile (`default` for the default profile).
Use the first column from `git ls-remote` below as COMMIT_SHA, or copy the full
40-character commit from the revision you reviewed on GitHub:

```sh
git ls-remote https://github.com/vice-magus-faolan/hermes-network-atlas.git refs/heads/main
hermes -p PROFILE plugins install https://github.com/vice-magus-faolan/hermes-network-atlas.git --ref COMMIT_SHA --no-enable
```

Hermes asks before it installs the `ruamel.yaml` dependency. In a script there
is no prompt: Hermes skips the dependency and leaves the plugin unprepared. Pass
`--yes-deps` to consent in advance. An install made with `--ref` stays at that
commit; see [pinned installs, upgrades and rollback](docs/operator-guide.md#pinned-installs-upgrades-and-rollback).

If this profile has used Atlas before, do not enable yet. Follow
[before you enable](docs/operator-guide.md#before-you-enable) instead, because
retained data and legacy files each need their own procedure. For a new
installation with no Atlas history, continue with:

```sh
hermes -p PROFILE plugins enable network-atlas
hermes -p PROFILE plugins show network-atlas
```

Installation scans the plugin and resolves its declared dependency. Enabling
changes the selected profile's plugin selection. Hermes can hot-reload a
responding gateway's commands; Atlas's Python tools appear in a new session.
If no gateway responds, follow the CLI's `hermes gateway restart` hint.

## Find policy and stored knowledge

Atlas uses the selected Hermes profile home, not the repository or working
directory. Native `plugins.entries.network-atlas.settings.policy` is operator policy, and
`plugin-data/network-atlas/atlas.sqlite3` is the default knowledge store. The default profile home is
`~/.hermes`; named profiles normally use `~/.hermes/profiles/NAME`.
An explicit `HERMES_HOME` can override the home. See
[profile-local configuration](docs/operator-guide.md#profile-local-configuration)
before editing anything. Profiles can share a database; each keeps its own policy.

Keep the profile and its native config private. Missing settings grant nothing.
Hermes loads and caches the policy. Atlas checks the policy Hermes returns on
every call. Installing, enabling and reading never move your database.

To stop collection offline, uninstall, or deliberately start with empty history,
follow [stop, uninstall and clean reset](docs/operator-guide.md#stop-uninstall-and-clean-reset).
Disable and remove keep the database and exports, so a reinstall can reuse old inventory.

## Read existing inventory — no scan

With Atlas installed and enabled in PROFILE, these commands only read stored data:

```sh
hermes -p PROFILE network-atlas status
hermes -p PROFILE network-atlas query --query-json '{"limit":10,"offset":0}'
hermes -p PROFILE network-atlas map --format markdown
```

In that profile's Hermes session, `/network status` and `/network map markdown`
read the same knowledge. Model-tool examples are listed below.
Query and map do not collect, schedule, initialize, or migrate the atlas. Map export
is a separate opt-in write. Empty inventory is not proof that no devices exist.
Status includes bounded `guidance`: eligible unapplied batches, currently authorized
inspection and discovery choices, historical unresolved identity and missing relationships.
These are suggestions, never automatic collection or permission changes. See the
[status guidance fields](docs/operator-guide.md#status-guidance).

Read provenance and timestamps before interpreting results: operator assertions,
direct observations, and explained inference remain distinct. A record is stale
when it is older than `retention.stale_after_days`. Atlas never marks a device
offline or deletes it because a check failed, timed out or got no reply.
Even fresh historical evidence does not prove reachability now. Device identity
is not inferred from an IP or hostname alone; unknown topology stays unknown.
See the [read-only workflow](docs/operator-guide.md#read-existing-knowledge) for
pagination, unidentified responses, endpoint history, and shared-store queries.

## Collect your LAN, reconcile, then map

Install iproute2 (the `ip` utility) for passive collection. Set the selected profile's
native policy, replacing `192.168.1.0/24` with your
actual LAN's canonical network. It enables passive collection only, not scanning:

```sh
hermes -p PROFILE config set plugins.entries.network-atlas.settings.policy '{"networks":{"home":{"cidr":"192.168.1.0/24","discovery":{"passive":true}}}}'
```

```sh
hermes -p PROFILE network-atlas discover --network home --mode passive
hermes -p PROFILE network-atlas reconcile --batch-id BATCH_ID
hermes -p PROFILE network-atlas map --format markdown
```

Replace BATCH_ID with the returned `batch_id`. Discovery stores evidence, and
reconciliation applies it to inventory. Passive collection reads this host's
interfaces and its neighbor cache, which can be empty or partial. It is not a
complete LAN census.

### Where devices come from

Atlas creates a device only from evidence that identifies it:

- **A universal MAC address.** A manufacturer-assigned (universally
  administered) unicast MAC has 0, 4, 8 or C as the second hex digit, as in
  `00:11:22:33:44:55` or `a4:5e:60:00:00:01`. A new one seen on the
  network becomes a device with one interface. New ones on the collecting host
  itself become interfaces of one device. A duplicated MAC, for example one shared
  by a bridge and its port, can stay unresolved.
- **An operator assertion.** The local `create` command records a device you know.
- **An authorized SSH inspection.** Reconciling the batch creates a device for an
  alias Atlas does not know yet, if at least one probe succeeded. If every probe
  failed, no device is created. See
  [machine inventory](#machine-inventory-from-an-authorized-ssh-alias).

Phones and laptops using private (randomized) Wi-Fi addresses, Docker
containers and some virtual machines use locally administered MACs: the second
hex digit is 2, 6, A or E, as in `02:42:ac:11:00:02` or `da:a1:19:00:00:01`.
These are not stable identities, so Atlas keeps their evidence as unresolved
instead of creating devices. Ping responses that report no MAC, and TCP/UDP
endpoint results, never create a device either, because an IP address alone does
not identify one. A ping response that reports a universal MAC is handled like
any other universal MAC. On a typical home network the first map can therefore
be empty.

### If the map is empty

An empty map is not an empty network. Check what Atlas recorded:

```sh
hermes -p PROFILE network-atlas status
hermes -p PROFILE network-atlas query --query-json '{"view":"unresolved","limit":10,"offset":0}'
hermes -p PROFILE network-atlas query --query-json '{"view":"unresolved","batch_id":"BATCH_ID","summary":true}'
```

With no devices, status `guidance.inventory_state` is `empty`, its `notes`
explain that this is not proof of an empty network, and `guidance.evidence_query`
names the `unresolved` view. Each unresolved item keeps the observed address,
the collector's label, `identity_state` and `identity_reason` (for example
`no_unique_stable_interface`). The batch summary counts what is still unresolved.
The [unresolved evidence guide](docs/unresolved-evidence.md) explains every field.

To build inventory without inventing identity:

- Record a device you know with `create`, then add its interface and address
  with the operator commands in
  [manual seeding](docs/atlas-core.md#operator-updates-and-manual-seeding).
- Inspect a host through an SSH alias that your policy authorizes, as described below.

Do not assign an unresolved address to an existing device because the IP matches.
To see which devices one observation could belong to, why, and what to do next, query
`{"view":"unresolved","evidence_id":"EVIDENCE_ID"}` with an `id` from the list above.
The answer is an inference and links nothing; see
[which device could this be](docs/unresolved-evidence.md#which-device-could-this-be).

## Machine inventory from an authorized SSH alias

If the selected profile already authorizes an existing OpenSSH alias, inspection
can bootstrap inventory without a pre-existing device ID:

```sh
hermes -p PROFILE network-atlas inspect --target lab-a
hermes -p PROFILE network-atlas reconcile --batch-id BATCH_ID
hermes -p PROFILE network-atlas query --query-json '{"device_id":"DEVICE_ID"}'
hermes -p PROFILE network-atlas map --format markdown
```

Use inspection's returned BATCH_ID and reconciliation's returned DEVICE_ID.
Successful fixed Linux probes supply hostname, OS, owned interfaces and addresses.
Partial or failed probes retain their actual outcomes. Endpoint responses and IP-only
discovery are not substitutes for device identity. Retained SSH routes and neighbors
can support inferred configured-next-hop relationships to already identified peers,
not physical links or current reachability. Query `{"view":"topology"}` for evidence
and unresolved reasons. See [logical topology](docs/authorized-ssh-inspection.md#logical-topology).

## Model tools

Replace DEVICE_ID and BATCH_ID with returned IDs. Collection examples require
matching local policy (the quick start enables only passive discovery).

- `network_query` — read stored inventory, status and guidance, or history; never discover.
  Example: `{"limit":10,"offset":0}`. For [what needs attention](docs/operator-guide.md#what-needs-attention)
  and why: `{"view":"health"}`. For [what changed](docs/operator-guide.md#what-changed-since-last-week)
  across the network: `{"view":"changes","since":"2026-10-02T12:00:00Z"}`. For
  [what connects to a device and depends on it](docs/operator-guide.md#what-connects-to-a-device-and-what-depends-on-it):
  `{"view":"connections","device_id":"DEVICE_ID"}`.
- `network_map` — render stored relations; export is an optional file write.
  Example: `{"format":"markdown","export":false}`.
- `network_discover` — store a bounded LAN observation batch without applying it.
  Example: `{"network":"home","mode":"passive"}`.
- `network_reconcile` — apply an eligible local LAN or SSH batch, with safe retries.
  Example: `{"batch_id":"BATCH_ID"}`.
- `network_inspect` — collect hostname, OS, interface and address inventory from an
  authorized SSH alias, even without an existing device. Reconcile its returned
  batch, then query or map the device. Example: `{"target":"lab-a"}`.
- `network_check_endpoints` — collect and persist explicitly configured TCP/UDP evidence.
  Example: `{"network":"home"}`; no device or service identity is created.
  To check only some allowed ports, add `"tcp_ports":[22,2222]`, `"udp_ports":[21027]` or
  an operator-defined `"group":"ssh"`; `"plan_only":true` shows the ports without contact.
  See [which ports a check uses](docs/endpoint-checks.md#which-ports-a-check-uses). On a private
  network, policy can let each check
  [choose its ports](docs/endpoint-checks.md#choosing-ports-per-check-on-a-private-network).
  For unfinished work, preview with `{"preview_batch_id":"BATCH_ID"}`, then
  explicitly make new subset checks with `{"continue_batch_id":"BATCH_ID"}`.
  [Continuation](docs/endpoint-checks.md#continue-unfinished-work--new-traffic) is
  distinct from no-contact resume and preserves original history.
- `network_update` — persist explained inference, never operator facts or access.
  Example: `{"device_id":"DEVICE_ID","field":"description","value":"Possible NAS","explanation":"Name suggests storage; unconfirmed"}`.

## Security boundaries

Atlas collects only what the selected profile's policy grants, runs only fixed
code-owned commands, and never deletes or marks a device offline because it was
not seen. Collection still has effects: TCP connects can consume connection slots
and generate logs, and UDP checks send one empty datagram per selected port.
TCP port 4403 and UDP ports 7, 19 and 4403 are always refused.
Read [SECURITY.md](SECURITY.md) before enabling active, endpoint or SSH
collection; it is the complete list of boundaries and trust assumptions.
Before upgrading Atlas, make a consistent SQLite backup as described in the
[operator runbook](docs/operator-guide.md#pinned-installs-upgrades-and-rollback).

## Guides

- [Operator runbook: setup, querying, updates, recovery](docs/operator-guide.md)
- [Atlas Core: provenance, identity, queries, shared storage](docs/atlas-core.md)
- [Unidentified discovery evidence and lineage](docs/unresolved-evidence.md)
- [LAN collection and reconciliation](docs/local-discovery.md)
- [ICMP/TCP host-discovery policy and limitations](docs/host-discovery-policy.md)
- [TCP/UDP endpoint policy, recovery, and shared queries](docs/endpoint-checks.md)
- [Authorized SSH inspection and transport trust](docs/authorized-ssh-inspection.md)
- [Security boundaries](SECURITY.md) · [Contributing and tests](CONTRIBUTING.md)

## License

Copyright (C) 2026 Network Atlas contributors.

This project is free software: you can redistribute it and/or modify it under
the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.
It is distributed without any warranty. See [LICENSE](LICENSE).

SPDX-License-Identifier: GPL-3.0-or-later
