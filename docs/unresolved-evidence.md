# Bounded read-only discovery evidence

`network_query` supports `view=unresolved`. This is an evidence page, NOT a device
inventory or a new collection path. It lists original collector observations
joined to their immutable batch, including unqualified cached data and originals
whose identity has since resolved. Check `identity_state` and qualification; a
NULL original `entity_id` alone never means unresolved identity.

## Request contract

Only `view`, optional `address`, optional `batch_id`, `summary`, `limit`, `offset`
and `evidence_id` are accepted for this view. Filters intersect. No device ID is
required.

- `address`: exact canonical unscoped IPv4/IPv6 literal. No CIDRs, hostnames,
  zone suffixes, normalized alternatives, wildcards or free text. The filter
  selects address-subject observations whose stored value contains that address;
  it does not search other fields or derive identity from an IP.
- `batch_id`: exact stored ID, 1–64 ASCII characters matching
  `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`. Unknown IDs fail, including on a missing store.
  An existing empty/failed batch returns an empty page. A foreign-context batch
  is valid read-only knowledge when the operator explicitly shares that store.
- `limit`: integer 1–100, or the lower current `limits.result_count` ceiling;
  default is that ceiling. Booleans/fractions/coercions fail.
- `offset`: integer 0–10000, or the lower current `limits.page_offset` ceiling;
  default 0. Advance offset by the returned page size while `has_more=true`.
- `summary`: boolean, default false. True requires one exact `batch_id` and offset
  zero; it returns compact current diagnostics instead of an evidence page.
  The optional address filter still intersects. See below for counts and bounds.
- `evidence_id`: the `id` of one original observation listed by this view. Accepted
  only with `view`; it adds an `identification` answer to that one item. See
  [which device could this be](#which-device-could-this-be).
- `batch_id` also works in the endpoints and topology views. The devices, status
  and history views reject it. Other inventory and history filters are rejected
  on this view. There are no SQL, path, command, source, policy or grant inputs.

Ordering is `observed_at DESC, id ASC`; immutable unique IDs break timestamp ties.
Fetch limit+1 before shaping results, return at most limit, and set `has_more`
exactly from the extra row. Duplicates are separate historical observations, not
silently deduplicated devices/responders. Each invocation has one read snapshot;
concurrent appends can shift offset pages between invocations (not a cursor or a
cross-request snapshot guarantee).

The detail response has `view`, `evidence`, `limit`, `offset`, `has_more`,
`total_count` (all retained originals matching the filters), `omitted_count`
(matching originals not in this page, including earlier pages),
`discovery_performed=false`, and an explicit historical-only reachability message.
A missing store gives the same empty shape and never creates directories/files.
The serialized byte cap also applies to empty responses.

## Compact uncertainty and current state

Reconciliation with uncertainty returns a compact projection of the complete
immutable application. `unresolved` samples at most five observations (or the
lower result_count); `unresolved_total_count` and `unresolved_omitted_count`
describe the full saved list. `conflicting` retains EVERY saved conflict record,
including duplicate MACs, ambiguous aliases and equal-rank disagreements without
an evidence ID. Its `conflicting_total_count` counts records and
`conflicting_omitted_count` is zero; the complete response must still fit the
configured byte/deadline bounds or it refuses. Conflict records are not device,
subject or observation counts, and can overlap unresolved observations.

`uncertainty` presents conflict diagnostics separately, before repetitive field
uncertainty: `conflict_record_count`, `conflict_reason_count`, at most five
`conflict_reasons` (or the lower result_count), and `omitted_conflict_reason_count`.
Each conflict reason counts saved records, without inventing evidence IDs or
subject identities. The complete `conflicting` list remains available even when
reason examples are omitted. Separately, `uncertainty` groups unresolved observations by
reason and identity/topology category, reporting `observation_count`, diagnostic
`subject_count`, and candidate-bearing `conflicting_observation_count` per reason.
Each reason has at most three example subjects with one original `evidence_id`
pointer, not an embedded evidence list. Reason/subject omissions are explicit.
Conflicts and topology reasons take precedence over repetitive candidate-free
interface fields. Collection completion and probe outcomes remain separate.

Diagnostic subjects belong only to the selected batch/origin, never canonical
devices. Repeated fields for one uniquely named interface/anchor count as one
subject. Ambiguous anchors and MAC-less labels retain probe/value qualification
where no interface can safely be selected; their subject count is not an estimate
of physical devices. Locally administered MACs remain unresolved. No identity
rule, original observation, saved application or audit total is changed.

Replays return the same application-time projection, including its original
applied_at and event IDs; they do not refresh uncertainty from newer evidence.
Older saved applications receive the same read-only projection without rewriting
their receipts. `evidence_query` points to complete native original pagination;
`current_summary_query` selects the separate present-state interpretation:

    hermes network-atlas query --query-json '{"view":"unresolved","batch_id":"BATCH_ID","summary":true}'

This response includes the batch/probe summary, retained `total_count`, and a
`summary` with mutually exclusive observation counts: `current_unresolved`,
`resolved`, `supporting`, `unapplied`, `unknown`, and `inactive` (each suffixed
`_observation_count`). Current identity follows the existing same-subject lineage;
current route support follows the topology resolver. Neighbor caches are supporting
metadata, and superseded/expired route configuration is inactive, not a current
failure. Unknown outcomes are not silently called unresolved. Identity resolution
does not establish current reachability or topology support.

The current `uncertainty` uses the bounded observation reason/subject shape, marked
`temporal_scope=current` instead of `at_application`. Summary replies intentionally
return no evidence rows (`omitted_count=total_count`, `has_more=false`); follow
`detail_query`, removing summary, to page all originals. Summary work is restricted
to one batch under the existing observations, operation and byte ceilings; an
over-limit batch refuses rather than returning a deceptively complete prefix.
It counts conflicting observations without listing candidates, so more candidates
than `result_count` refuse only the detail response, not the summary.
Unrelated batches do not consume that batch's observation ceiling. Detail
pagination remains usable independently of this optional summary ceiling.

## Evidence and provenance

Each evidence item exposes:

- Original observation `id`, `subject_kind`, typed `subject_anchor`,
  `entity_id=null`, `address` (address subjects only), `field` and decoded `value`.
  An unresolved anchor is a collector label, not a stable device/interface ID.
- `source`, `confidence`, `evidence_kind`, `qualified`, `observed_at`, explanation
  and neighbor state. Qualification is stored native evidence, not a tool flag.
- `freshness`: `fresh` for qualified observed data from now minus
  `stale_after_days` through now, inclusive; `stale` when strictly older; `future`
  if newer than the reader's clock; `unqualified` for cached/non-observed data.
  This classification never refreshes any stored timestamp or establishes live
  connectivity. Cached REACHABLE neighbors remain unqualified.
- `historical_responder_evidence`: qualified observed ping responses, or SSH
  device-subject response evidence. Local interface configuration and SSH address/
  interface inventory do NOT prove a response from each stored IP. Even true means
  response evidence at its recorded time, not currently reachable.
- `batch`: ID, collector, source, policy_context, local_policy_context,
  scope_kind/name/value, start/end time, original completion, whole-batch
  probe_summary and scope_absence_eligible. Summaries count all legacy V1 outcomes
  and none/local_host/exact_network/exact_target coverage independently of page
  size, including additive `not_started` from serial /28 collection. Address-level
  address_count/address_outcome_counts exclude the synthetic scope probe;
  aggregate-only historical records do not invent address counts from the CIDR.
  Complete/partial/failed is shown unchanged; a positive row in a partial batch
  does not attest full subnet coverage. Legacy per-address /24 and /25 records
  remain readable; old timeout ambiguity is not retroactively reclassified.
- `probe`: stored ID/name, outcome/diagnostic, coverage_kind/value, start/end time
  and absence eligibility. Local-host and exact-network/target coverage differ.
  A scope-coverage probe is counted in the batch total, not an additional host.
- `application`: this batch's stored application ID, batch_id, applied_at, or
  null if never applied; original identity_reason/candidate_device_ids and
  resolved_device_ids; optional latest same-subject `lineage` as described below.
- `current_address_candidate_device_ids` and `address_ownership_conflict`:
  bounded current canonical assignment candidates, separately from identity
  lineage. Two owners are an explicit address conflict. Even one owner does NOT
  attest that a MAC-less historical ping response came from that device.

An eligible complete ping batch supports only “not observed in that exact run,”
not offline/deleted. Partial/failed/passive batches cannot prove broad absence.
This view preserves coverage context; it never applies absence or changes state.

## Identity and subsequent lineage

Historical originals remain visible, including resolved ones. Attached copies
are not duplicated into this evidence page. The state vocabulary is:

| identity_state | Meaning |
| --- | --- |
| never_reconciled | No application of this batch and no eligible later same-subject application |
| reconciled_unresolved | Saved application identifies this evidence as unresolved, with no candidates |
| reconciled_conflicting | Saved unresolved candidates or multiple resolved device copies prevent unique identity |
| resolved_in_batch | An attached copy from this application resolves this original to one device |
| applied_without_identity_result | Application exists but no saved unresolved reason or attached identity copy explains this row; not silently called unresolved |
| subsequently_resolved | Latest eligible same-subject application has a unique attached identity copy |
| subsequently_conflicting | Latest eligible same-subject application has identity candidates/multiple resolved devices |
| subsequently_unresolved | Latest eligible same-subject application remains unresolved without candidates |
| subsequent_identity_unknown | Latest eligible application lacks usable identity outcome |

`identity_reason`, `candidate_device_ids`, `resolved_device_ids` and `application`
describe the ORIGINAL batch. `lineage` separately includes the latest eligible
application ID/batch/time, its state/reason/candidates/resolved_device_ids. Thus
subsequently_resolved can retain the original unresolved reason without lying
about either historical outcome. A subsequent conflict supersedes a prior
resolution in the displayed state, not in immutable history.

Lineage requires exact stored subject_kind and typed subject_anchor equality
AND the SAME origin policy_context. Original-row copy proof additionally matches
field, value and probe. Later evidence must have an observed_at at least as new
as the original. An already-applied original requires a later application append
sequence; a never-applied original requires a subsequently collected batch. The
latest eligible application append sequence is deterministic even when timestamps
tie. Unresolved collector labels additionally require equal field/value, preventing
label reuse across different addresses. An IP match with a new MAC is NEVER
same-subject lineage. Such address candidates are shown separately. This is
read-only interpretation of stored lineage, not reconciliation or an identity
authorization engine. Retired/known/stale devices are not reactivated by reading.

## Which device could this be

Copy an item's `id` from the evidence page and ask about that one observation:

    hermes network-atlas query --query-json '{"view":"unresolved","evidence_id":"EVIDENCE_ID"}'

The response keeps the ordinary `evidence` item unchanged and adds
`identification`. Three things stay separate:

- `evidence[0]` is the historical observation and its saved outcome.
- `candidates` are inference from stored records. `established` is always false on
  a candidate, and nothing is saved or linked by asking.
- `current` in each candidate is the present inventory record: name, hostname,
  status, last sighting and whether it holds the observed address now, on the
  observation's own network.

Private addresses repeat across networks, so an address counts for or against a
device only if it was recorded in the same scope as the observation: the same
profile, network name and CIDR, or the same inspected SSH alias. Other observations
attached to stored assignments of that address are background, sampled in
`address_context` and never counted for or against a device:

- `origin: "other_scope"`: recorded from another profile, network or inspection.
- `origin: "not_recorded"`: recorded without a network, for example with the
  operator's address command. It may be the same network, but Atlas cannot tell.

Each entry in `address_context.records` is one attached observation with its own
`evidence`, so a device seen three times on another network gives three records. One
assignment can hold observations from several networks: those from the observation's
own scope count, and the others are still listed here. An assignment with no address
observation attached is one `not_recorded` record. `ended_at` belongs to the whole
assignment. At most five records are shown, or `limits.result_count` if lower: active
assignments first, then the most recent observation. `omitted_count` is the exact number
of such records not shown.

This is not every sighting of the address. An observation attached to no assignment,
because its batch is not reconciled or it stayed unresolved, is neither shown nor in
`omitted_count`. List those with `{"view":"unresolved","address":"192.0.2.10"}`.

The item's own `current_address_candidate_device_ids`
and `address_ownership_conflict` still cover every network, so they can name devices
that are only context here. A universal MAC identifies its device on any network.

| `status` | Meaning |
| --- | --- |
| `established` | A saved reconciliation already identified the observation (`resolved_in_batch` or `subsequently_resolved`). `established` names the device, the application that did it and any evidence that now conflicts. |
| `supported_candidate` | Exactly one device is assessed `meets_identity_rule` or `corroborated`. Still not a link. |
| `no_safe_match` | There are candidates, but none can be singled out safely. |
| `no_candidate` | No stored device matches on evidence that counts; check `address_context`. This does not prove a new device. |

Each candidate has an `assessment`:

- `meets_identity_rule`: reconciliation's existing rules name this device, from one
  unshared universal MAC or, for an SSH batch, the alias's only device. A new
  interface of the local host joins the one device that other interfaces in the same
  collection already identify. Any contradictions are still listed.
- `corroborated`: no contradiction, and either two different kinds of evidence agree
  or a universal MAC or SSH alias matches where the rule itself cannot apply.
- `weak`: only an address, only a hostname, or only a private/randomized MAC.
  Several records of the same address are still one kind of evidence.
- `contradicted`: some stored evidence counts against it.

`supports` lists `universal_mac`, `unstable_mac`, `local_host`, `ssh_alias`, `address`
and `hostname` matches. Hostnames recorded only as model inference are ignored.
`contradictions` lists an identifier recorded on another device,
an address assignment that ended before the observation, a different MAC at the
address, a different hostname from the same inspection, or retirement. Each support
points to stored `evidence`: its ID, batch, originating profile, scope, source,
confidence, qualification and time. Each contradiction has an `evidence` list with
the same fields plus the `device_id` each record belongs to; `different_hostname` also
has `reported_evidence_id` for the inspection's own hostname. `device_retired` has an
empty list: it is an operator's flag, not evidence about the observation. Find an ID
in that device's `view=history`, or follow the batch with `view=unresolved`. Address
support also has `timing`: `spans_observation`, `last_recorded_before_observation` or
`first_recorded_after_observation`. Its `first_seen` and `last_seen` cover only the
observation's own scope.

An SSH alias belongs to the profile that collected the batch. `ssh_alias` matches use
the association stored for that originating profile, even when another profile sharing
the store asks; the reader's own mapping of the same alias name is not used.

`missing` says what the identity rules still need. `next_actions` lists supported
actions, the preferred one first; `effect` says whether an action is `read_only`,
`changes_inventory` or does nothing (`none`). The query runs none of
them. It suggests only what the current profile's policy allows, and each action
checks policy again when you request it. `leave_unresolved` is always available
until the observation is established. It comes first when there is no supported
candidate and no saved batch to apply, and when applying a batch would record a new
device although a stored one may be the same host: an SSH alias without a device, or
a local host whose interfaces are recorded on several devices. For SSH, if you know
the host, associate the alias with it before reconciling.

`review_inspection_access` is a read-only device query. Its `access` list shows the
device's SSH aliases and whether this profile's policy authorizes each one now. The
answer never gives a target to inspect, because policy can change after you read it.
Inspection reads a target as an alias first, so a saved device ID would select another
host once an alias with the same spelling is authorized. If you decide to inspect:

1. Repeat the device query and read the alias that is authorized now.
2. Verify outside Atlas which host that alias reaches now, for example in your OpenSSH
   configuration. Stop if you cannot.
3. Request the inspection separately, with that alias and not the device ID.

An inspection reports what the host has now, not who sent the older observation. The
action is left out when the device has no single authorized alias of its own, or when
more aliases are stored than `limits.result_count` lets Atlas check, including old ones
you no longer authorize and those of other profiles sharing the store. The rest of the
answer is unaffected.

`review_address_assignments` is also read-only. It lists every device that currently
holds the address, on any network. Do not end an assignment because of this conflict:
one assignment can span several networks, and ending it ends it for all of them.
`address_context` is a sample of recorded evidence, so it cannot show that an
assignment belongs to one network only. Leaving the conflict in place is safe.

`read_device` is the only action for an established observation. All three device
lookups are left out when a device they would return already has more aliases,
interfaces or addresses on one interface than `limits.result_count`, because the device
query would refuse. An established answer can then have no `next_actions`. You can still
page that device's past observations with `view=history`, but they do not replace its
current record or its `access` list: do not read current addresses or authorized aliases
from them. A suggested lookup can still refuse for another limit, such as
`limits.output_bytes`, or because records were added since.

The answer never suggests a collection. `network_discover` takes only a network name,
and a name can be given another CIDR after you read the answer. The steps below are only
for an unresolved network observation that has an address but no MAC: `batch.scope_kind`
is `network`, `subject_anchor.kind` is `unresolved` and the item's own `address` is not
null. They do not apply to a private/randomized MAC, or to SSH evidence such as a
hostname, which is tied to its alias.

They also do not apply to the name or state of a local interface without a MAC, such as a
tunnel. Those are separate observations whose `address` is null, even when another row of
the same batch has the interface's address. Later evidence at that address can support
only the address row. Leave the name and state unresolved.

Evidence with a universal MAC could add address support, but only from the same network
and the profile that collected the observation. Before you decide to collect it:

1. Check `batch.local_policy_context`. If it is `false`, another profile collected the
   observation. Evidence collected under your current profile cannot add address support,
   even with the same network name and CIDR, and seeing the observation in a shared store
   gives you no authority to collect for that profile. Leave it unresolved, or have the
   originating profile's operator follow these steps there.
2. Read `configured_scopes` in `view=status` and find the observation's
   `batch.scope_name`.
3. Compare its `cidr` with the observation's `batch.scope_value`. If they differ, or the
   name now means another place, do not collect for this question.
4. Request the collection separately. The result is new evidence and never links this
   observation.
5. Reconcile the new batch before you ask again. Until then it adds no address support.
   Reconciling is a separate decision: it applies the whole batch and changes the
   inventory.

Shortened synthetic answers. A pending ping reply with a universal MAC that is
already recorded on one device:

```json
{"status": "supported_candidate", "established": null,
 "candidates": [{"device_id": "DEVICE_ID", "established": false, "assessment": "meets_identity_rule",
   "supports": [{"signal": "universal_mac", "evidence": {"evidence_id": "EVIDENCE_ID", "batch_id": "BATCH_ID"}},
                {"signal": "address", "timing": "last_recorded_before_observation"}],
   "contradictions": []}],
 "missing": [{"need": "reconciliation"}],
 "next_actions": [{"action": "reconcile_batch", "effect": "changes_inventory"}, {"action": "leave_unresolved"}]}
```

A reply without a MAC, from an address that moved from one device to another. A second
network uses the same address, which changes nothing:

```json
{"status": "no_safe_match", "established": null,
 "candidates": [
   {"device_id": "CURRENT_HOLDER", "assessment": "weak", "supports": [{"signal": "address"}], "contradictions": []},
   {"device_id": "FORMER_HOLDER", "assessment": "contradicted", "supports": [], "contradictions": [
     {"reason": "address_on_other_device", "device_ids": ["CURRENT_HOLDER"],
      "evidence": [{"device_id": "CURRENT_HOLDER", "evidence_id": "EVIDENCE_ID"}]},
     {"reason": "address_ended_before_observation",
      "evidence": [{"device_id": "FORMER_HOLDER", "evidence_id": "EVIDENCE_ID"}]}]}],
 "address_context": {"records": [{"device_id": "OTHER_NETWORK_DEVICE", "origin": "other_scope"}], "omitted_count": 0},
 "missing": [{"need": "universal_mac"}],
 "next_actions": [{"action": "leave_unresolved", "effect": "none"}]}
```

Limits:

- It explains one observation and reads only stored records.
- An address-only observation, such as a ping reply without a MAC, never becomes
  linked later, not even when the same address is identified: new evidence is stored
  beside it. An SSH observation about the inspected host, such as its hostname, has no
  MAC either but is tied to the alias. It can become `established` when its own batch
  is reconciled, or when the same profile inspects that alias again and reconciles.
- Reconciliation applies a whole batch, not one observation, and other evidence
  applied first can change the outcome.
- Assignment times are when Atlas recorded evidence or an operator's statement, not
  proof of who used the address in between.
- Scope is judged by stored labels. Two profiles watching the same physical network,
  or a network whose name or CIDR you changed, count as different scopes. A name and
  CIDR reused for a different place in one profile count as the same scope.
- SSH route and neighbor records are refused; use `view=topology`. So are IDs of
  copies attached to a device, which `view=history` lists.
- More matching devices in total, or records of one kind, than `limits.result_count`
  refuses instead of hiding a candidate or conflict, also for an established
  observation. So does a response over `limits.output_bytes` or an exceeded deadline.
  `address_context` is the exception: it is a sample, and `omitted_count` is exact for
  assignment evidence only.

## Bounds and trust

Pages and per-row candidate/lineage detail are capped by result_count. Oversized
identity detail fails instead of truncating conflicts. Stored JSON/text evidence
payloads and saved receipts are bounded before JSON parsing; oversized payloads
refuse without returning a truncated value. Saved receipts are bounded
before JSON parsing by the reader's output_bytes; a lowered byte cap may refuse
older larger receipts even for limit=1. Final JSON uses that same output cap.
Reconciliation replay also reads the original batch to project uncertainty: a
populated saved result that fits output_bytes can still refuse when the current
limits.observations is lower than its original-row count. It does not reapply or
truncate the saved application. Restore sufficient configured capacity to replay;
original evidence pagination remains independent of that summary row ceiling.
Saved unresolved entries require string evidence_id/reason and an optional list
of string candidate_device_ids; every referenced ID must belong to an original
observation in that application batch. Malformed/foreign/missing entries fail with
a controlled public error, including replay, original reads and subsequent lineage. It names
the run whose receipt is invalid, which through lineage can be a later run than the one you
asked for, and never repeats what the receipt contains.
Conflict records may omit evidence_id; any supplied ID has the same membership
requirement. No receipt is
rewritten or repaired by reading it.
One operation_timeout_seconds budget covers the read, with SQLite progress
interruption during long statements, bounded busy waits, Python phase checks and
snapshot cleanup on failure. No unbounded receipt or lineage walk is exposed.
Reading never reconciles, edits policy, writes an audit event, collects, exports
or grants access. Reading unresolved evidence works on any store from schema 1
to 6. Collection needs schema 6.

Shared-store foreign-profile observations remain visible, labeled by their batch's
origin and `local_policy_context=false`. They do not become the reader's last
local discovery and do not grant collection, SSH inspection or reconciliation
permission. The reader's policy is reloaded by native tool/CLI handlers. A separate
nonshared store cannot reveal the other store's observations. Same-UID processes
and trusted local SQLite producers remain outside an OS isolation guarantee.

## Zero devices does not mean zero evidence

Devices come only from universal MACs, operator `create` and reconciled SSH
inspection. Passive neighbors with randomized or locally administered MACs and
MAC-less ping responses stay here instead, with `identity_reason`
`no_unique_stable_interface` once reconciled. TCP/UDP endpoint results are kept
separately in the endpoints view and never create devices. Reconciliation can therefore
legitimately report no new canonical devices alongside positive unresolved
evidence; see [where devices come from](../README.md#where-devices-come-from).
Ask for evidence, not invented owners, names, types, links or access:

    hermes network-atlas query --query-json '{"view":"unresolved","limit":10}'
    hermes network-atlas query --query-json '{"view":"unresolved","address":"192.0.2.10","limit":10}'
    hermes network-atlas query --query-json '{"view":"unresolved","batch_id":"<returned-batch-id>","limit":10,"offset":0}'

The model equivalent is `network_query` with the same JSON arguments. The slash
inventory show command still requires a canonical ID; use the tool or query CLI
for unresolved evidence. Examples use synthetic addresses.
Filter interpretation of returned items by identity_state and
historical_responder_evidence to answer “which responding addresses remain
unidentified”; do not count all originals as unresolved responders.

See [CONTRIBUTING.md](../CONTRIBUTING.md) for isolated behavioral tests and
[SECURITY.md](../SECURITY.md) for the trust model and verification limits.
