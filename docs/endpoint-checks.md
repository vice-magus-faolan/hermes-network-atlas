# Durable native TCP/UDP endpoint checks

Illustrative receipt for a two-address, two-port check:

```json
{"batch_id":"<returned-id>","persisted":true,"applied":true,"projected":true,
 "queryable":true,"stage":"queryable","collection_performed":true,
 "completion":"complete","observation_count":4,
 "state_counts":{"open":2,"closed":2,"no_response":0,"unavailable":0,"not_started":0},
 "selected_ports":{"tcp":[22,2222],"udp":[]}}
```

| Field | Meaning |
| --- | --- |
| `persisted` | The immutable batch is saved |
| `applied`, `projected` | Its endpoint rows are committed; the two are always reported together |
| `queryable` | A fresh readback verified the batch |

Collection completion is separate: failed checks can still be saved and queried.
These are historical transport outcomes, not service identification or device identity.

If `persisted=true` but `queryable=false`, save the returned batch ID and run
`hermes network-atlas resume-endpoints <returned-id>` (or
`/network resume-endpoints <returned-id>`). Do not rescan to finish projection or
readback. Resume never recollects and cannot duplicate rows or audit events.
The receipt's `stage` and flags retain the actual committed progress on failure.

## Operator policy

Endpoint checking has its own opt-in grant on each named IPv4 network. Existing
`discovery.ping`, `discovery.tcp_ports`, ICMP and SSH permissions do not enable it.
No policy means no endpoint traffic.
The selected scope must also satisfy the default private/link-local admission or
have explicit `networks.NAME.allow_public: true`; see
[collection grants](operator-guide.md#collection-grants-and-limits).

```yaml
version: 1
networks:
  home:
    cidr: 192.168.1.0/24
    discovery:
      ping: false
    endpoints:
      enabled: true
      tcp_ports: [22, 2222, 8006, 8384, 22000]
      udp_ports: [21027, 22000]
```

Each endpoint list can contain **0..32** distinct strict integer ports in
1..65535, excluding 4403. The 32-port ceiling gives smaller networks useful
headroom without permitting an arbitrary port sweep; it is a selection limit,
not a concurrency setting. `enabled` defaults false and is the master switch for
both protocols. With `enabled: true`, at least one list must be nonempty unless
[port choice](#choosing-ports-per-check-on-a-private-network) is on; each
protocol is selected only by its own settings. UDP-only policy uses `enabled: true`,
`tcp_ports: []` (or omitted), and a nonempty `udp_ports` list. Omitted/empty UDP
means no UDP traffic, even when TCP is selected. Set `enabled: false` to pause
both protocols while retaining valid port lists in native settings; set it true
to re-enable those selections. Lists are strictly validated even when disabled.
Status shows effective empty selections while paused, not the retained lists.
Stop active collectors before changing grants and use a fresh native process or
session as needed: Hermes owns settings caching/snapshots, not an Atlas watcher.
UDP accepts up to 32 distinct strict integer ports in 1..65535, excluding 7, 19
and 4403 (echo/chargen loop/reflection risk and conservative radio protection).
The same numeric port can appear once in each protocol. These are selection
ceilings, not independent work allowances. IPv4 ranges have at most 256 addresses.
Network/broadcast and special destinations are recorded as excluded, not contacted.
Host-discovery TCP defaults `[80, 443]` and its separate four-port ceiling remain
unchanged. Older Atlas versions reject endpoint lists longer than four ports.

Before planning or traffic, the **full address count × (TCP count + UDP count)**
must fit `limits.observations` (hard ceiling 4096), including excluded destinations
and work that may never start. The five-TCP/two-UDP /24 above needs 1792 records.
A /24 can admit at most 16 protocol/port selections at that ceiling; more require a smaller scope,
not aliases or overlapping copies of a LAN. A lowered record limit can also
require a smaller list or scope. Invalid list errors name
`network.endpoints.tcp_ports` or `network.endpoints.udp_ports`; a valid
list whose grid is too large names `limits.observations`. No limit is raised
automatically, and admission does not promise all endpoints will be checked.

### Choosing ports per check on a private network

On your own LAN you can allow port choice once per protocol, then name the ports in each
check instead of listing them in policy first:

```yaml
    endpoints:
      enabled: true
      choose_tcp_ports: true
```

```sh
hermes network-atlas check-endpoints home --tcp-ports 22,2222
hermes network-atlas check-endpoints home --tcp-ports 445
```

- `choose_tcp_ports` and `choose_udp_ports` are separate and both default to false. TCP
  choice never allows UDP, or the reverse. Without them, the lists below stay the exact
  limit, as before.
- They let anyone who can ask this profile for a check name any port of that protocol
  except the excluded ones (TCP 4403; UDP 7, 19 and 4403). Use lists instead if some
  devices on the network have other ports that must not be contacted.
- They need a private (RFC1918) or link-local `cidr`. Atlas refuses them on any other
  network, even with `allow_public: true`; list the ports there.
- One check can still name at most 32 ports per protocol, and its whole grid must fit
  `limits.observations` (16 ports on a /24).
- A check that names no ports uses `defaults`, or else the listed ports. With neither,
  it is refused. It never means every possible port.
- `enabled: false` pauses choice too. Only policy can turn it on: a request or a saved
  batch cannot.

### Allowed ports, default ports and groups

`tcp_ports` and `udp_ports` list what is **allowed** without port choice. By default a
check uses all of them. Two optional settings let a check use fewer, without editing
policy each time:

```yaml
    endpoints:
      enabled: true
      tcp_ports: [22, 445, 2222, 8006]   # allowed
      udp_ports: [21027]                 # allowed
      defaults:                          # used when a check names no ports
        tcp_ports: [22, 8006]
      groups:                            # names for ports people ask about together
        ssh: {tcp_ports: [22, 2222]}
        smb: {tcp_ports: [445]}
        sync: {tcp_ports: [8006], udp_ports: [21027]}
```

- Without `defaults`, a check that names no ports uses every listed port, as before.
  With `defaults`, it uses exactly those ports: a protocol missing from `defaults`
  is not checked.
- A group is shorthand, not a grant. A group or default that names a port this network
  does not allow is refused when someone uses it, and none of its ports are checked.
  Other selections and stored queries keep working, so you can revoke a port first
  and tidy the groups afterwards.
- `defaults` and each group need at least one port and follow the same port rules,
  including the excluded ports. A network can have up to 32 groups.
- `configured_scopes` in `status` shows the listed ports (`endpoint_ports`,
  `endpoint_udp_ports`), port choice (`endpoint_choose_tcp_ports`,
  `endpoint_choose_udp_ports`), `endpoint_defaults` (`null` means every listed port) and
  `endpoint_groups`.

Atlas versions before this feature reject `defaults`, `groups`, `choose_tcp_ports` and
`choose_udp_ports` as unknown keys and then refuse the whole policy. Remove them before
going back to an older version.

### Which ports a check uses

Name the ports by protocol, or name one group:

```sh
hermes network-atlas check-endpoints home --tcp-ports 22,2222
hermes network-atlas check-endpoints home --group ssh
hermes network-atlas check-endpoints home --udp-ports 21027
hermes network-atlas check-endpoints home --group ssh --plan-only
```

The slash command takes the same options, for example
`/network check-endpoints home --group ssh`. The model tool takes
`{"network":"home","tcp_ports":[22,2222]}`, `{"network":"home","udp_ports":[21027]}`
or `{"network":"home","group":"ssh"}`.

Only the named ports are checked. Naming TCP ports never adds UDP, or the reverse;
name both to check both. `--plan-only` (`"plan_only":true` for the tool) shows what the
same request would check, without network contact and without saving anything. For
`ssh` on the /24 above:

```json
{"network":"home","scope_value":"192.168.1.0/24","selected_ports":{"tcp":[22,2222],"udp":[]},
 "eligible_count":508,"excluded_count":4,"observation_count":512,
 "stage":"plan","collection_performed":false,"persisted":false}
```

The 4 excluded pairs are the network and broadcast addresses. They are recorded, not
contacted. Receipts and continuation previews also show `selected_ports`, unless a low
`limits.output_bytes` leaves no room for it. A plan that does not fit that limit is
refused, never cut short. A check also needs room for its recovery receipt, so a low
limit can allow the plan and still refuse the check before any contact.

Atlas refuses the request before any contact or saved record if a list is empty or
invalid, a port appears twice, an option is repeated, ports and a group are given
together, the group is unknown, or any port is not allowed for that protocol. The
error names the field and where to look, not the value you sent.

Only the ports in use count against `limits.observations`. If every listed port is too
many for one check, a narrower selection still works. An oversized default is refused,
never cut short.

### Saved checks and later policy changes

A saved batch keeps its ports. Resume, preview and continue take only the batch ID and
refuse a port selection; to check other ports, start a new check.

| Later change | Resume and preview (no contact) | Continue (new contact) |
| --- | --- | --- |
| Another port is added or removed | Work | Works, with the batch's own ports |
| `defaults` or `groups` change | Work | Works, with the batch's own ports |
| A port whose checks were all attempted is no longer allowed | Work | Works |
| A port that still has unattempted checks is no longer allowed | Work | Refused before any reservation or contact |
| `enabled: false` | Work | Refused if checks remain |
| Network removed, renamed or its CIDR changed; another profile | Refused | Refused |

Continue never skips a withdrawn port, because that would quietly change the check.
Allow the port again if that is still intended, or start a new check.

Each batch lists its ports and counts its results in its own immutable `batch_stored`
event, so no store upgrade is needed. Atlas requires the event and the saved results to
agree exactly. Batches saved by older versions have only the count; their ports come from
the saved results, which must match that count and cover every address. Missing or changed
evidence is refused as damage, never read as a smaller check. Older Atlas versions can
query every batch, but resume or continue one only if it used all the ports in their lists.

Callers select a configured name and allowed ports, never addresses, commands or bounds.
Operator limits can only lower V1 ceilings. Checks share one operation deadline,
concurrency/rate limit (at most 32 starts/second) and nonrenewing per-host budget;
fair reduced attempt deadlines leave time for later ports and durable storage.
There are no retries, helper processes, DNS/ICMP prerequisites or raw sockets. The
four-probe concurrency, operation/host deadlines, output cap and persistence
reserve do not grow with the selected list; later ports may remain `not_started`.
Owned sockets close on completion or interruption.

Longer TCP/UDP lists shorten each individual wait within that same per-host
budget. A slow host can therefore yield `no_response` even while its service is
functioning. Continuation checks only never-started endpoints; it does not retry
attempted endpoints, including `no_response`. Select fewer ports or a narrower
scope when that genuinely matches the work needed, rather than overlapping
network aliases or larger budgets. A narrower scope reduces total work but does
not lengthen an individual host's wait for an unchanged port list.

The TCP handshake itself may consume connection slots or cause remote logs and
kernel retransmissions. This is not a zero-effect probe. 4403 is excluded at both
policy and socket boundaries because connection contention can affect radio
clients. Other sensitive endpoints remain an operator selection risk.

### UDP method and limits

`udp_empty_datagram_v1` sends exactly one zero-byte UDP datagram over an ordinary
connected nonblocking IPv4 socket to the selected unicast address/port. Connecting
only selects the peer; local connect/send success never qualifies as a response.
Atlas accepts only an empty reply from that exact numeric peer/port on the owned
socket before its nonrenewing deadline. Nonempty data from that exact peer is
remembered only as a boolean while waiting for a valid empty reply; wrong-peer
data does not qualify, and late replies lose to expiry. All reads consume the
shared receive/time budget. Raw contents
are discarded. No broadcast, multicast, raw ICMP/error queues, caller bytes,
service payloads or automatic retries are used.

An accepted empty reply is `open` with diagnostic `udp_empty_reply`: historical
transport response only, not a successful service handshake. After the send,
connected-socket `ECONNREFUSED` is `closed`/`udp_kernel_rejected`, a kernel-reported
rejection, not an authenticated remote verdict (a firewall/local stack can reject).
If an on-time exact-peer nonempty reply arrived but no valid empty reply followed,
expiry is `no_response`/`udp_nonempty_reply_inconclusive` with
`qualification=unvalidated_udp_reply_only`. Query and status preserve that
diagnostic, distinct from silence (`effective_transport_deadline`); it is not
open, validated service evidence or authenticated identity. A later valid empty
reply before expiry can still win. Receive-budget/local-error diagnostics retain
their existing precedence. Unreachable or silence is `no_response`; no conclusion about listening/closed/
filtered service state follows. Other local errors remain `unavailable`.
Receive failures/receive-budget exhaustion after sending retain attempted coverage;
budget exhaustion before sending is `not_started`. No unavailable outcome is retried.

UDP has no transport transaction ID. Correlation is limited to the connected
ephemeral socket, numeric peer and receive lifetime, not authentication or proof
against spoofing/delayed packets after OS tuple reuse. No old socket is reused by
Atlas, and each owned socket closes at completion/interruption. Even an empty
datagram can generate remote logs, application processing, ICMP and firewall state.

UDP 22000 and 21027 are supported only as these unicast empty-datagram targets.
Typical Syncthing QUIC/local-discovery implementations may ignore them. This
does not implement QUIC negotiation, authenticated synchronization, or Syncthing
broadcast/multicast local discovery. A timeout is expected for many functioning
services. A service-aware nonempty-payload method would need separate fixed-byte
design/review and explicit authorization; no arbitrary application-payload API exists.

## Commands and recovery

The model tool is `network_check_endpoints` with exactly one selection:
`{"network":"home"}` to collect, `{"batch_id":"<returned-id>"}` to resume,
`{"preview_batch_id":"<returned-id>"}` to preview remaining work, or
`{"continue_batch_id":"<returned-id>"}` to explicitly make new TCP/UDP checks.
The same operation is exposed through the native local CLI and slash command:

```sh
hermes network-atlas check-endpoints home
hermes network-atlas resume-endpoints <returned-id>
```

```text
/network check-endpoints home
/network resume-endpoints <returned-id>
```

`collection_performed` is false on resume. `completion` is complete only when
every eligible check produced its supported reply or rejection, partial when some succeeded, and
failed when none succeeded (including zero eligible work). Excluded destinations
do not prevent completion; they remain in immutable history and final
`state_counts`/`observation_count` alongside every failed or unstarted check.

Resume requires the original profile and the same network name and CIDR in its policy,
with `allow_public` where that CIDR needs it. It makes no contact, so it does not need
the ports to be allowed still; see
[later policy changes](#saved-checks-and-later-policy-changes).
An `endpoint policy` recovery error means a removed network, a changed CIDR or damaged
records. Restore the original network only if still appropriate, then resume the saved
batch; do not delete history or recollect.
These errors are reported before observation-budget limits, even if a larger CIDR
exceeds the existing budget. Only the saved batch's own grid counts against that budget,
and a refusal for its size names `limits.observations`.
If lowered record/output limits prevent recovery, restore sufficient limits
within existing ceilings. No automatic policy expansion occurs. A failure before
persistence cannot promise a recoverable ID; another collection is a new check.

`network_reconcile` remains the identity-oriented LAN/SSH route and rejects
endpoint batches. Endpoint projection creates no devices, interfaces, address
assignments, aliases, SSH capabilities, assertions or topology.

## Continue unfinished work — new traffic

After a timed-out collection, use its saved ID. First resume it if projection or
readback failed. Then preview, explicitly continue once, and inspect the returned
successor ID:

```sh
hermes network-atlas preview-endpoints BATCH_ID
hermes network-atlas continue-endpoints BATCH_ID
hermes network-atlas preview-endpoints SUCCESSOR_BATCH_ID
```

Slash equivalents are `/network preview-endpoints BATCH_ID` and
`/network continue-endpoints BATCH_ID`. Preview is read-only: no transport,
database creation/upgrade, evidence changes or policy changes. `remaining` lists
up to the configured query-result cap; `omitted_remaining` counts the rest.
`progress.scope=selected_batch_ancestry` labels the selected batch and its ancestors,
not its latest descendants. Its historical `total`, `attempted`,
`responded`, `still_unattempted`, `excluded` and non-excluded `unavailable` counts
describe that selection only. An old root's counts do not reflect later progress;
select the returned `successor_batch_id` and repeat as needed to inspect later runs.
Attempted counts open/closed/no-response probes and post-send UDP receive failures,
not unavailable local socket setup. Receive failures remain in `unavailable` too.

Continue makes NEW TCP/UDP traffic only for saved `not_started` tuples. It never
retries open, closed, no-response or unavailable results, and never contacts
excluded destinations. Current profile ownership and the exact original named
network and CIDR must still match, and policy must still allow every protocol/port
that has unattempted checks; evidence or another profile cannot
grant access. The original grid must still fit `limits.observations`. All existing
invocation deadlines, concurrency/rate, socket cleanup and output/record ceilings
still apply, with the [continuation persistence reserve](#continuation-persistence-reserve)
described below. A continuation can remain partial: inspect its successor preview
before choosing another explicit invocation. No scheduler or automatic retry exists.

Original batches, completion, applications and probe timestamps stay unchanged.
Successors store only their selected subset with new times; endpoint query rows
carry `parent_batch_id` (null for original runs). Cumulative progress combines
historical runs, not a simultaneous census, current reachability or device identity.
An `exhausted` selection means no continuable work, not that every endpoint answered.

The immutable reservation and exact saved subset establish parent/child order;
UTC timestamps are historical evidence, not a causal clock. A backward UTC step
between runs or between reservation and child start does not invalidate a legitimate
saved successor. Times are never clamped or rewritten, and timestamp-sorted query
rows can therefore place a successor before its parent. Status `last_collection`
also selects by UTC `ended_at`, not causal successor order, so it can still show
an older ancestor after rollback. Follow preview's `successor_batch_id` to the
newer successor; ancestry progress follows the reservation links instead.
Operation and host deadlines use monotonic time.
Within each batch, probe times must still be ordered inside the batch envelope.
A clock reversal during collection that violates that envelope prevents saving
the child; its reservation remains uncertain, with no automatic recollection.

Each parent reserves at most one immutable successor before traffic. Repeating or
concurrently continuing that same parent never recollects: it returns the saved
successor's no-contact recovery result, or `uncertain` if the reserved child is not
durable. Preview reports `continued` and `successor_batch_id` for a saved successor;
select that ID to make further progress. If projection failed, resume that child.
An uncertain reservation can mean active collection OR a producer that crashed,
was interrupted or failed to save. Confirm that the original producer exited or
reached its original operation deadline, then preview the parent again. A claim's
creation time and a newly lowered current timeout do not establish that original
deadline. Waiting or previewing cannot restore unsaved evidence. Do not start
another full check to bypass the reservation. If no child was saved after the
producer ended, retain the parent and reserved child IDs: effects are unknown,
no child can be resumed, and the reservation is not cleared.
Do not delete history or assume nothing ran. A separately chosen new full check
can repeat prior contacts; it is not recovery. This is not crash-exactly-once TCP.
`limits.observations` bounds each batch and the original authorized grid, not the
sum of historical rows. Superseded `not_started` rows do not consume a cumulative
quota. Complete ancestry validation counts against the real operation deadline.
Continuation refuses before reservation or traffic if validation leaves
insufficient time for useful collection and its persistence reserve. After this
validation-budget refusal, no successor is reserved and no endpoints are contacted.
If `limits.operation_timeout_seconds` was lowered, the operator can explicitly
increase it within the existing **120-second ceiling**, then repeat
`continue-endpoints` with the **same saved batch ID**. Atlas never raises it
automatically. If already at the ceiling, retain the saved IDs/history and report
the capacity limit for operator review; do not delete/reset evidence or start a
full rescan to bypass it.

### Continuation persistence reserve

Continuation always reserves one quarter of `limits.operation_timeout_seconds`
for persistence, even when `limits.busy_timeout_ms` is lowered. A full check instead
reserves the smaller of `limits.busy_timeout_ms / 1000` seconds and that quarter.
With the defaults (120 seconds overall, 5000 ms busy timeout), collection deadlines
are **90 seconds for continuation versus 115 seconds for a full check**, measured
from operation start. Validation and reservation consume part of that same window;
these are not promises of that much socket time or complete coverage.

A continuation run normally validates the batch history once and reuses that
result when it saves the new batch. If another process commits to the store after
that validation starts, Atlas validates the history again under the reservation
lock, before it reserves a successor or contacts anything. Both passes share the
original operation deadline, so a second pass can cause the validation-budget
refusal described above. A later recovery run validates the history again from
the database. Per-batch reads
and retained probe objects are bounded, with a separate structural limit of 4096
batches (including the root). That structural limit is not an execution-time
guarantee: large retained or zero-progress histories can exhaust the time budget
first. A structural-limit
refusal names the batch bound: retain the saved IDs/history for operator review,
not deletion or a full rescan. If a lowered `limits.observations` blocks the original
grid, check that setting against the grid before retrying within the hard ceilings.

## Read historical evidence

```sh
hermes network-atlas query --query-json '{"view":"endpoints","limit":20}'
hermes network-atlas query --query-json '{"view":"endpoints","address":"192.168.1.8","limit":20}'
hermes network-atlas query --query-json '{"view":"endpoints","batch_id":"<returned-id>","limit":20}'
hermes network-atlas status
```

`network_query` accepts these same filters. `limit`/`offset` are bounded by local
policy, ordering is timestamp plus unique probe ID, and `has_more` is explicit.
`total_count` counts matching historical outcomes, including failed/unstarted
checks. Each row retains the numeric address, protocol, port, fixed `probe_method`, state, original UTC check
time, diagnostic and probe ID, exact collector/batch/profile/network scope and
collection completion. Qualified means the method's historical response/rejection only:

- `open`: TCP connected; it does not prove which service or device answered;
- `closed`: TCP refused; it is not a listening service;
- `no_response`: connect timed out or reported host unreachable (`tcp_host_unreachable`);
- `unavailable`: excluded destination or unavailable local transport;
- `not_started`: no check began before its applicable budget expired.

For UDP, `open`/`closed` mean only the empty reply/kernel rejection defined above;
`no_response` includes unreachable and unvalidated replies. They do not inherit
TCP handshake semantics. Protocol is part of every endpoint identity and each
continuation preview tuple; TCP/UDP at the same numeric address/port never collapse.

Host unreachable is a timeout-style result of connect/SO_ERROR, not a local
socket-setup failure. It does not prove a SYN was sent or a host is absent.
The shared host-discovery transport reports this same diagnostic without
creating positive response evidence. Permission, protocol and other local socket
failures remain distinct unavailable diagnostics.

Coverage says transport attempted or not checked, never complete host inventory.
All rows are historical; current reachability and identity remain not established.
`device_id` is always null. Existing or conflicting address assignments cannot
attach this evidence to either old or new owners after DHCP/address reuse.
Device/topology map exports do not turn TCP/UDP rows into devices or links; use
the endpoint query/CLI JSON for protocol-aware historical evidence.

Normal status exposes distinct recorded endpoint
address/protocol/port tuples (`endpoint_count`), all historical outcomes
(`endpoint_observation_count`), distinct tuples with at least one historical
response (`responding_endpoint_count`), evidence batches and unprojected batches.
These are separate from identified-device counts. A configured but unstarted
endpoint is not represented as a responder.

## Sharing and upgrades

Profiles can explicitly configure the same physical `store.shared_sqlite_path`.
A fresh second profile can query the same evidence without collection/SSH grants;
knowledge is global to that file, but collection and resume authority stay local.
No config or permissions are copied. A profile using another store sees nothing
from the shared file. Same-UID/native code remains trusted; SQLite is not an OS
security boundary.

The [schema history](atlas-core.md#schema-history) lists what each store schema
adds. Reads work on any store from schema 1 to 6, and do not migrate. Writes need
schema 6, and collection checks the schema before network effects. New empty
stores start at schema 6. Even additive indexes are applied by an explicit
transactional operator upgrade, never as silent DDL during an ordinary open.
Only the deliberate local operator command upgrades an existing selected store:

```sh
hermes -p PROFILE network-atlas upgrade-store --writers-stopped
```

Before this command, make a private consistent SQLite backup (including committed
WAL data), coordinate compatible versions for every shared reader/writer, and stop
all writers. The flag is an operator acknowledgment, not process detection. The
command takes no path or target version: it uses that profile's selected store.
No model tool, slash command or policy opt-in can perform this upgrade.
The transaction copies exact old projection values and retains original
batch/probe/application rows and immutable guards. Legacy
TCP-only batches retain `tcp_endpoint` provenance; UDP-containing batches use
`endpoint`, with per-probe `tcp_endpoint`/`udp_endpoint` evidence kinds.
Batch/application envelope versions remain 1. Read-only opens support schema 1..5
without migration (schema 1 has no endpoint rows). Upgrade failure rolls back DDL
and the version together; keep writers stopped and cold-retry the same explicit
command after addressing the failure. Repeating a completed upgrade is harmless.
Nonempty unversioned/future schemas still fail closed. Schema-6 stores require
compatible readers AND writers; no downgrade is provided. After upgrade, verify
status and historical queries before restarting writers. Restoring a pre-upgrade
backup after new writes would lose those writes: preserve both histories for
operator recovery instead. Older binaries can contact endpoints before learning
they cannot persist, so do not restart them against the upgraded store.

SSH greeting/banner reading is not supported; those inputs fail closed. TCP
checks send/read no application bytes; UDP replies are bounded and discarded.
No credentials or host keys are touched, and an
open customary port does not grant SSH access. Service/version/OS/NSE and
vulnerability scanning or external scan imports are outside this feature.
The UDP method above supplies bounded transport evidence, not QUIC or
broadcast/multicast discovery.
