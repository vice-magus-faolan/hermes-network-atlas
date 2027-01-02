# Security boundaries

Network Atlas observes and remembers; it does not administer infrastructure.
It is not a generic shell, vulnerability scanner, or privileged network manager.

## Collection and authorization

Collection is explicit and restricted to named networks, enabled methods, or SSH
aliases in the selected profile's operator-controlled policy. Missing policy
grants no collection. Hermes loads the policy. If `config.yaml` is invalid,
Hermes may keep using the last policy it loaded. If the Atlas policy Hermes
returns is malformed, Atlas refuses to collect. Atlas checks the returned policy
on every invocation. Tool arguments, stored facts, past
successes and shared evidence cannot grant or expand access. Query and map only
read stored knowledge; map export is a separate explicit local write.

Configured IPv4 scopes contain at most 256 addresses; IPv6 is passive/storage-only.
Active discovery and TCP/UDP endpoints require RFC1918/private or IPv4 link-local
scopes unless that exact network has `allow_public: true` in operator policy.
The opt-in never overrides sensitive-destination/port or resource exclusions.
Passive collection and historical reads do not require it; saved active-work
recovery/application rechecks current authority. See
[collection grants](docs/operator-guide.md#collection-grants-and-limits).
Routes never authorize additional ranges. Passive collection reads local `ip`
JSON. Legacy active discovery uses bounded Nmap host discovery, not service/OS,
script or UDP scanning. Opt-in sockets use numeric authorized destinations,
at most four configured TCP host-discovery ports or 32 separately enabled TCP
endpoint ports, up to 32 independently configured UDP ports, and Linux ICMP echo
datagrams under existing permissions. UDP excludes 7, 19 and 4403; UDP enablement
does not follow from TCP. `endpoints.enabled: false` disables both protocols,
even with retained valid lists. Callers can name fewer of the allowed ports, or an
operator-defined group of them; neither callers, groups nor defaults can add a port.
On a private or link-local network only, operator policy can set `choose_tcp_ports` or
`choose_udp_ports` so that callers may name any port of that protocol except the excluded
ones. Both default to false, and `allow_public` does not extend them to other networks.
This widens which services an authorized caller can contact, so keep lists where that
matters. A check that names no ports never means every possible port.
Saved checks stay readable and recoverable without contact by their original profile
while the network name and CIDR match. New contact needs current permission for every
port with unattempted checks; a saved record never supplies it.
The address/protocol/port grid in use must fit the existing observation ceiling
before traffic; larger selections do not increase concurrency/rate or deadlines.
There is no raw-socket/helper fallback, sudo or privilege grant.
TCP checks send/read no application bytes; ICMP sends only an eight-byte header.
TCP handshakes can still consume connection slots, generate logs and trigger
kernel retransmissions. Port 4403 is refused without override because contention
can affect radio clients; other sensitive endpoints remain an operator risk.
UDP sends exactly one zero-byte unicast datagram, with no service-specific payload,
broadcast or multicast. Only an empty reply from the exact connected peer within
the owned socket lifetime or a post-send kernel-reported rejection qualifies.
Local connect/send success, silence, malformed/wrong-peer/late replies do not.
An on-time exact-peer nonempty reply retains an inconclusive diagnostic, never
packet contents, validation or authenticated identity; a later valid reply can win.
UDP correlation is not authentication or protection against spoofing/OS tuple
reuse. Logs, remote processing, firewall state and ICMP remain possible effects;
QUIC and Syncthing local-discovery handshakes are not implemented.
See [LAN collection](docs/local-discovery.md), [host discovery](docs/host-discovery-policy.md)
and the separate opt-in [endpoint policy](docs/endpoint-checks.md).

## Fixed commands, bounded execution and SSH

Local subprocesses use code-owned fixed argv with `shell=False`, null stdin,
closed inherited descriptors and their own process group. Callers cannot supply
commands, SSH options, flags or arbitrary destinations. The POSIX runner streams
combined stdout/stderr under a byte cap, kills only its owned group and reaps its
direct child on success, failure, deadline, output overflow or interruption.
The leader PID is retained until group cleanup to prevent PID-reuse signalling.
Deliberately self-detaching executables are outside this trusted-command boundary.

Code enforces command, host and whole-operation deadlines, shared concurrency,
output, record and query limits. Policy can lower, not raise, their hard ceilings.
Owned sockets close on completion/cancellation. Collection runs outside database
write locks; atomic persistence and rollback protect existing history. Deadlines
are cooperative bounds, not hard real-time guarantees against OS descheduling or
blocked filesystem calls.

Explicit endpoint continuation reserves a unique successor before traffic and
checks only saved unattempted tuples under current matching local grants. Preview
and resume make no traffic. An interrupted reservation without a saved child stays
uncertain and cannot automatically recollect; crash-exactly-once network effects
are not claimed. Original history is never rewritten. See
[continuation recovery](docs/endpoint-checks.md#continue-unfinished-work--new-traffic).

SSH resolves only a current authorized alias or a uniquely mapped device ID and
runs seven fixed read-only Linux probes. It requires BatchMode and strict existing
host keys, with no key auto-acceptance/update, PTY, forwarding, LocalCommand,
multiplex reuse or backgrounding. Credentials remain with OpenSSH, not Atlas.
Unknown/changed keys and unsupported options fail rather than weakening transport.
The remote account normally executes the fixed command through its login shell;
no caller text is interpolated. [SSH transport details](docs/authorized-ssh-inspection.md)
list the exact probes and hardened options.

Native plugins, same-UID code, installed executables, remote accounts and local
SSH configuration are trusted. ProxyJump, ProxyCommand and Match exec can execute
local commands or reach other machines; hardened options do not sandbox those
paths. Local SSH group cleanup cannot guarantee termination of remote descendants.
Atlas restricts its own tool surface, not other tools or the account's abilities.

## Evidence, sharing and privacy

Remote output and discovered labels are untrusted data: parsers bound and validate
them, never execute or obey them. Raw probe output is discarded. Operator facts,
qualified observations and explained inference remain distinct. Model updates
cannot attest operator origin; the local operator CLI is a trusted route, not
cryptographic human attestation or isolation from other same-UID processes.
IPs/hostnames alone never merge devices, and unknown topology is not invented.
Passive caches and failed/partial checks cannot prove absence. Even complete ping
coverage means only "not observed in that run", not offline or deleted. Historical
success and packet-free capability diagnostics do not prove reachability now.
Retirement remains operator-owned. See [provenance and identity](docs/atlas-core.md).

Profiles may share a database; each keeps its own collection/SSH policy and local
exports. Native config-only clones inherit policy grants and absolute store
bindings, including those written by conversion: they can write the source's
database until deliberately rebound. See [clone guidance](docs/operator-guide.md#cloning-a-converted-profile).
Native managed directories follow the process umask. Atlas creates new databases
as 0600 and resets the selected database file to 0600 on every writable open,
including shared stores; loosened modes for cross-UID sharing do not persist.
This is not a 0700 storage-directory guarantee or a general permissions repair
for native config, WAL sidecars, backups or unselected legacy stores.
File permissions and SQLite do not isolate same-UID processes. Keep
configuration, SQLite/WAL, history, exports and backups private; they can reveal
addresses, hostnames, aliases and topology. Use a consistent SQLite backup before
upgrades. Generated exports are not authoritative or cross-file atomic; regenerate
both after interruption. See the [operator runbook](docs/operator-guide.md).

Default storage uses the public per-call `plugin_data_dir` API, which can create
Hermes-managed directories even for a read. This is not database initialization
or collection. The explicit legacy converter requires stopped writers and no
concurrent settings edits and explicit acceptance before importing legacy policy
that is not already the current native policy. Missing settings are not proof of
first use: legacy grants may have been revoked. Retained-data recovery must restore
only the database binding, not import old grants. The converter uses SQLite backup (including committed WAL),
refuses divergent destinations/settings, and retains originals. It does not
claim a database/settings cross-file transaction or automatically delete backups.

## Testing and reporting

CI acquires stock Hermes/dependencies online and exercises real native enable/status
in fresh synthetic homes. It then runs validate, doctor and application tests
non-root with Docker networking disabled and capabilities dropped. Fixtures use
synthetic, non-forwarding transports and deny Python connect/bind/DNS attempts;
that Python tripwire alone is not an OS sandbox for executable children. These
checks do not validate a real LAN, SSH host key, production install or live gateway.
Examples are synthetic; actual collection requires the operator's selected scope.

Request a private reporting channel through [repository issues](https://github.com/vice-magus-faolan/hermes-network-atlas/issues),
giving only a non-sensitive description of the affected feature. Do not publish
exploit details, real atlas databases, policy, private exports, keys, passwords or
tokens. Share sensitive evidence only after arranging a confidential channel.
