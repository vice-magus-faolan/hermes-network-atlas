# SPDX-License-Identifier: GPL-3.0-or-later
"""What in the stored inventory needs attention, why, and where its evidence is; read-only.

Every rule is one that another view already applies: device freshness, canonical fact
selection, current address assignments, alias anchors and unresolved lineage. Each query
returns one row per counted unit, so counts are exact and only examples are paged.
An offered query must answer within the same limits, so each one is run in this snapshot
first. Conflicts point to single history records, because device details refuse a device
that has more records than one page.
Shared history and this profile's own collection status are never mixed.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import json
import sqlite3
import time

from .batches import reconciliation_scopes
from .config import Policy
from .errors import BoundsError, ReceiptError
from .facts import DEVICE_HISTORY, evidence, freshness, history_page, selection_cte
from .storage import Store, encode, response_json, timestamp
from .unresolved import read_evidence

# finding: (counted unit, meaning)
FINDINGS = {
    "stale_devices": ("devices", "No direct evidence within retention.stale_after_days. This is the age of a record, "
                                 "not a failed check, and never means offline."),
    "address_conflicts": ("addresses", "One address is currently assigned to several devices. They can be on separate "
                                       "networks, so do not end an assignment for this reason alone."),
    "field_conflicts": ("fields of a device or interface", "The best available evidence disagrees, so Atlas selects "
                                                           "no value."),
    "mac_conflicts": ("MAC addresses", "Interfaces of several devices have one MAC, so it identifies none of them."),
    "ssh_alias_conflicts": ("SSH aliases of a profile", "One alias is mapped to several devices, so it identifies "
                                                        "none of them."),
    "unresolved_identities": (
        "MACs, addresses or inspected hosts, per collecting profile and network or SSH alias",
        "Applied evidence that Atlas could not tie to one device. Leaving it unresolved is a valid outcome. "
        "Several entries can be one machine."),
    "incomplete_coverage": ("collection scopes of this profile", "The latest run did not finish its checks. A timeout "
                                                                 "can simply mean that nothing answered. Missing "
                                                                 "evidence never means offline."),
    "unknown_coverage": ("collection scopes of this profile", "No recent usable run says what is there now. This is "
                                                              "missing knowledge, not an empty network."),
    "unapplied_runs": ("collection scopes of this profile", "The latest run is saved but not reconciled, so the "
                                                            "inventory does not include its evidence yet. The same "
                                                            "run can also be listed for its coverage.")}
UNAPPLIED = "The latest run has not been reconciled."
# state: (coverage finding, reason). The other states limit no coverage. Whether the run
# is applied is counted separately, because any recorded run can be unapplied.
COVERAGE = {
    "never_collected": ("unknown_coverage", "This profile may collect here, but has no recorded run."),
    "future_run": ("unknown_coverage", "The latest run is dated after this read. Check the clocks."),
    "failed": ("incomplete_coverage", "No check of the latest run succeeded."),
    "partial": ("incomplete_coverage", "Some checks of the latest run did not succeed."),
    "outdated": ("unknown_coverage", "The latest run is older than retention.stale_after_days."),
    "coverage_not_recorded": ("unknown_coverage", "The latest run did not record which addresses it covered."),
    "awaiting_reconciliation": (None, ""),
    # Network, broadcast and other special addresses are never checked, so an
    # ordinary ping run is stored as partial even when nothing went wrong.
    "current_except_excluded": (None, ""),
    "current": (None, "")}
# These records repeat the failure of another probe in the same run, or describe
# an address that Atlas never checks. Neither is a check that went wrong.
NOT_SHORTFALLS = ("destination_excluded", "incomplete_methods", "incomplete_scope")

_LATEST_RUNS = """SELECT r.*,EXISTS (SELECT 1 FROM applications p WHERE p.batch_id=r.id) AS applied,
    EXISTS (SELECT 1 FROM probes p WHERE p.batch_id=r.id AND p.absence_eligible=1) AS covered
  FROM (SELECT b.*,ROW_NUMBER() OVER (PARTITION BY policy_context,collector,scope_name,scope_value
      ORDER BY ended_at DESC,rowid DESC) AS position FROM batches b
    WHERE collector IN ('local_passive','ping','ssh') AND (policy_context=?)=?) r
  WHERE position=1 ORDER BY collector,scope_name,scope_value,ended_at DESC,id"""

# Originals that a saved application left unresolved, unless a later application of
# the same subject replaced them: the lineage rule of view=unresolved, in one pass.
# Collector labels such as neighbor_3 are positions in one run. Counting by MAC or
# address instead keeps a repeated sighting one entry. A host's own loopback or
# virtual interface is not an unidentified machine unless it matches another device.
# A run whose own interfaces belong to several devices has no identified host.
# A run with no attached interface at all takes the host of later applied runs of the same
# profile and exact scope, if the host's own records in all these runs name no other device.
# A record names the device it is attached to, each candidate saved when it was applied, every
# device that has its MAC now, and every device that holds its address now in the record's scope,
# whether the record itself is attached or not. Only an attached record proves a host; the others
# can only contradict it. Addresses repeat between networks, so a holder counts only if its open
# assignment has an attached observation from the record's own profile, network and CIDR, or SSH
# alias: identification.SAME_SCOPE. An assignment without a recorded scope never matches.
# Saved candidates are not scoped: reconciliation chose them from every network at that time.
# Replaced records still count as evidence here, though not as findings.
# Later means collected later: a backlog is reconciled newest first.
# Holders are listed once per scope. Checking them for each own record instead would read all
# evidence of a reused address again for every run that had it.
# A candidate field that is no list becomes text that is no JSON, so reading it fails.
# Saved candidates find their record by its ID. Joined to every own record instead, SQLite
# would scan all of them again for each one.
_UNRESOLVED = """WITH saved AS (
    SELECT json_extract(e.value,'$.evidence_id') AS evidence_id,
      MIN(CASE COALESCE(json_type(e.value,'$.candidate_device_ids'),'null') WHEN 'null' THEN '[]'
        WHEN 'array' THEN json_extract(e.value,'$.candidate_device_ids') ELSE 'invalid' END) AS candidates
    FROM applications p,json_each(p.result_json,'$.unresolved') e GROUP BY 1),
  holders AS MATERIALIZED (
    SELECT DISTINCT a.address,i.device_id,b.policy_context,b.scope_kind,b.scope_name,b.scope_value
    FROM addresses a JOIN interfaces i ON i.id=a.interface_id
      JOIN observations e ON e.subject_kind='address' AND e.entity_id=a.id JOIN batches b ON b.id=e.batch_id
    WHERE a.ended_at IS NULL),
  named AS (
    SELECT o.batch_id,d.id AS device_id,d.id IS COALESCE(i.device_id,o.entity_id) AS attached
    FROM observations o JOIN applications p ON p.batch_id=o.batch_id
      LEFT JOIN addresses a ON o.subject_kind='address' AND a.id=o.entity_id
      LEFT JOIN interfaces i ON i.id=COALESCE(a.interface_id,o.entity_id)
      CROSS JOIN devices d ON d.id IN (SELECT COALESCE(i.device_id,o.entity_id)
        UNION ALL SELECT device_id FROM interfaces WHERE mac_address=json_extract(o.subject_anchor,'$.value'))
    WHERE o.subject_kind IN ('device','interface','address')
      AND o.evidence_kind IN ('ssh_response','local_interface')
    UNION ALL
    SELECT o.batch_id,h.device_id,0
    FROM observations o JOIN applications p ON p.batch_id=o.batch_id JOIN batches b ON b.id=o.batch_id
      CROSS JOIN holders h ON h.address=json_extract(o.value_json,'$.address') AND h.policy_context=b.policy_context
        AND h.scope_kind=b.scope_kind AND h.scope_name=b.scope_name AND h.scope_value=b.scope_value
    WHERE o.subject_kind='address' AND o.evidence_kind IN ('ssh_response','local_interface')
    UNION ALL
    SELECT o.batch_id,d.id,0 FROM saved s CROSS JOIN observations o ON o.id=s.evidence_id
      CROSS JOIN devices d ON d.id IN (SELECT value FROM json_each(s.candidates))
    WHERE s.candidates<>'[]' AND o.evidence_kind IN ('ssh_response','local_interface')),
  owners AS (
    SELECT batch_id,MIN(device_id) AS first_named,MAX(device_id) AS last_named,
      MIN(CASE WHEN attached THEN device_id END) AS lowest,MAX(CASE WHEN attached THEN device_id END) AS highest
    FROM named GROUP BY batch_id),
  runs AS (
    SELECT b.id,w.lowest,w.highest,MIN(w.lowest) OVER onward AS later_owner,
      MIN(w.first_named) OVER onward AS first_named,MAX(w.last_named) OVER onward AS last_named
    FROM batches b LEFT JOIN owners w ON w.batch_id=b.id
    WINDOW onward AS (PARTITION BY b.policy_context,b.collector,b.scope_name,b.scope_value
      ORDER BY b.ended_at DESC,b.rowid DESC ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)),
  hosts AS (
    SELECT id AS batch_id,CASE WHEN lowest=highest THEN lowest
      WHEN lowest IS NULL AND first_named=last_named THEN later_owner END AS host FROM runs),
  originals AS (
    SELECT o.*,b.policy_context,b.scope_kind,b.scope_name,json_extract(o.subject_anchor,'$.kind') AS anchor_kind,
      MAX(o.observed_at) OVER (PARTITION BY b.policy_context,o.subject_kind,o.subject_anchor,
        CASE WHEN json_extract(o.subject_anchor,'$.kind')='unresolved' THEN o.field END,
        CASE WHEN json_extract(o.subject_anchor,'$.kind')='unresolved' THEN o.value_json END
        ORDER BY p.rowid DESC GROUPS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS replaced_at
    FROM observations o JOIN batches b ON b.id=o.batch_id JOIN applications p ON p.batch_id=b.id
    WHERE o.entity_id IS NULL AND o.subject_kind IN ('device','interface','address')),
  remaining AS (
    SELECT o.*,s.candidates,h.host,o.evidence_kind IN ('ssh_response','local_interface') AS own,
      CASE WHEN o.subject_kind='address' THEN json_extract(o.value_json,'$.address') END AS address
    FROM originals o JOIN saved s ON s.evidence_id=o.id LEFT JOIN hosts h ON h.batch_id=o.batch_id
    WHERE o.replaced_at IS NULL OR o.replaced_at<o.observed_at),
  subjects AS (
    SELECT *,own AND host IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM json_each(candidates) c WHERE c.value<>host) AS host_interface,
      CASE WHEN own AND host IS NULL THEN 'host' WHEN anchor_kind='mac' THEN 'mac'
        WHEN address IS NOT NULL THEN 'address' ELSE 'label' END AS subject_type,
      CASE WHEN own AND host IS NULL THEN scope_name WHEN anchor_kind<>'mac' AND address IS NOT NULL THEN address
        ELSE json_extract(subject_anchor,'$.value') END AS subject,
      EXISTS (SELECT 1 FROM addresses a WHERE a.address=remaining.address AND a.ended_at IS NULL) AS on_record
    FROM remaining),
  numbered AS (
    SELECT *,ROW_NUMBER() OVER (PARTITION BY policy_context,scope_kind,scope_name,host_interface,subject_type,subject
      ORDER BY qualified DESC,candidates<>'[]' DESC,observed_at DESC,id) AS position FROM subjects)
  SELECT policy_context,scope_kind,scope_name,host_interface,subject_type,subject,COUNT(*) AS observation_count,
    MAX(qualified) AS direct,MAX(on_record) AS on_record,MAX(observed_at) AS latest_observed_at,
    MAX(CASE WHEN position=1 THEN id END) AS evidence_id,
    MAX(CASE WHEN position=1 THEN candidates END) AS candidates
  FROM numbered GROUP BY policy_context,scope_kind,scope_name,host_interface,subject_type,subject
  ORDER BY host_interface,on_record,direct DESC,latest_observed_at DESC,subject,evidence_id"""

# The run whose saved receipt has a shape that _UNRESOLVED cannot read. Run only after a failure.
_UNREADABLE_RECEIPT = """SELECT batch_id FROM applications WHERE CASE WHEN NOT json_valid(result_json) THEN 1
    ELSE EXISTS (SELECT 1 FROM json_each(result_json,'$.unresolved') e WHERE CASE e.type WHEN 'text' THEN 1
      WHEN 'object' THEN COALESCE(json_type(e.value,'$.candidate_device_ids'),'null') NOT IN ('array','null')
      ELSE 0 END) END
  ORDER BY rowid LIMIT 1"""


def _slice(rows: Iterable, start: int, limit: int) -> tuple[list, int]:
    """Keep the requested rows and count all of them."""
    kept, count = [], 0
    for row in rows:
        if start <= count < start + limit:
            kept.append(row)
        count += 1
    return kept, count


def _cited(row) -> dict:
    """One stored record with its provenance. Its free-text explanation stays in the history view."""
    return {**{key: value for key, value in evidence(row).items() if key != "explanation"},
            "batch_id": row["batch_id"]}


@dataclass(frozen=True)
class _Read:
    """One request over one snapshot. Without a store every query is empty."""

    store: Store | None
    policy: Policy
    now: datetime
    limit: int
    offset: int
    checked: dict[str, bool] = field(default_factory=dict)

    @property
    def cutoff(self) -> str:
        return timestamp(self.now - timedelta(days=self.policy.stale_after_days))

    @property
    def context(self) -> str:
        return str(self.policy.home)

    def rows(self, sql: str, bindings: tuple | dict = ()) -> Iterator:
        if self.store is None:
            return
        for row in self.store.connection.execute(sql, bindings):
            self.store.check_deadline()
            yield row

    def page(self, rows: Iterable) -> tuple[list, int]:
        return _slice(rows, self.offset, self.limit)

    def conflict(self, rows: Iterable) -> tuple[list, int, list]:
        """Bound the detail inside one example, count all of it and point to its records.

        `rows` start with records that disagree. One record cannot show a conflict, so
        at least two are pointed to even when the limit lets only one be shown.
        """
        kept, total = _slice(rows, 0, max(2, self.limit))
        return kept[:self.limit], total, [
            {"device_id": row["device_id"], "evidence_id": row["id"], "evidence_query": self.record(row)}
            for row in kept]

    def offer(self, query: dict) -> dict | None:
        """The query if its exact answer fits every configured limit in this snapshot, else None.

        It is run, not predicted: repeating another view's bounds here would let an offered
        query refuse. Only an exceeded limit withholds it. Invalid stored evidence or an
        expired deadline is an error of this report too, never a missing link.
        """
        if self.store is None:
            return None
        key = encode(query)
        if key not in self.checked:
            limits = self.policy.limits
            params = {"limit": limits.result_count, "offset": 0, **query}
            try:
                response_json(history_page(self.store, params) if query["view"] == "history"
                              else read_evidence(self.store, params, self.now), limits.output_bytes)
                self.checked[key] = True
            except BoundsError:
                self.checked[key] = False
        return query if self.checked[key] else None

    def record(self, row) -> dict | None:
        """The history page that ends with this record of row's device, or None beyond the limits."""
        if row["id"] is None:
            return None
        before, = next(self.rows(
            "SELECT COUNT(*) FROM observations WHERE " + DEVICE_HISTORY +
            " AND (observed_at<:at OR (observed_at=:at AND id<:id))",
            {"device": row["device_id"], "at": row["observed_at"], "id": row["id"]}))
        offset = min(before, self.policy.limits.page_offset)
        limit = before - offset + 1
        if limit > self.policy.limits.result_count:
            return None
        return self.offer({"view": "history", "device_id": row["device_id"], "limit": limit, "offset": offset})

    def device(self, device: str) -> dict:
        """Name a device without choosing between conflicting labels."""
        cte, bindings = selection_cte(self.now, self.policy.stale_after_days, subject=("device", device))
        labels = {row["field"]: json.loads(row["value_json"]) for row in self.rows(
            cte + "SELECT * FROM canonical WHERE conflict=0 AND field IN ('canonical_name','hostname')", bindings)}
        row, = self.rows("SELECT * FROM devices WHERE id=?", (device,))
        return {"device_id": device, "canonical_name": labels.get("canonical_name"),
                "hostname": labels.get("hostname"), "last_seen": row["last_seen"],
                "status": freshness(row, self.now, self.policy.stale_after_days)}


def _finding(name: str, count: int, examples: list, **detail: object) -> dict:
    unit, meaning = FINDINGS[name]
    return {"finding": name, "count": count, "unit": unit, "meaning": meaning, **detail,
            "examples": examples, "omitted_count": count - len(examples)}


def _stale(read: _Read) -> tuple[dict, dict]:
    """Count every device once by its freshness and list the stale ones, latest first."""
    counts: dict[str, int] = dict.fromkeys(("observed", "stale", "known", "retired"), 0)

    def stale() -> Iterator:
        for row in read.rows("SELECT * FROM devices ORDER BY last_seen DESC,id"):
            status = freshness(row, read.now, read.policy.stale_after_days)
            counts[status] += 1
            if status == "stale":
                yield row
    rows, count = read.page(stale())
    examples = []
    for row in rows:
        # The record behind last_seen.
        record = next(read.rows(
            "SELECT *,:device AS device_id FROM observations WHERE " + DEVICE_HISTORY +
            " AND subject_kind<>'relationship' AND qualified=1 AND observed_at=:at ORDER BY id LIMIT 1",
            {"device": row["id"], "at": row["last_seen"]}), None)
        examples.append({"device": read.device(row["id"]), "last_sighting": _cited(record) if record else None,
                         "evidence_query": read.record(record) if record else None,
                         "reason": f"The last direct evidence is from {row['last_seen']}."})
    return counts, _finding("stale_devices", count, examples)


def _address_conflicts(read: _Read) -> dict:
    # A conflict between retired devices only is history, here and below.
    rows, count = read.page(read.rows(
        "SELECT a.address,COUNT(DISTINCT i.device_id) AS devices FROM addresses a "
        "JOIN interfaces i ON i.id=a.interface_id JOIN devices d ON d.id=i.device_id WHERE a.ended_at IS NULL "
        "GROUP BY a.address HAVING devices>1 AND MIN(d.retired)=0 ORDER BY a.address"))
    examples = []
    for row in rows:
        held, total, records = read.conflict(read.rows(
            "SELECT o.*,a.id AS assignment_id,a.last_seen,i.id AS interface_id,i.device_id FROM addresses a "
            "JOIN interfaces i ON i.id=a.interface_id JOIN observations o ON o.id=a.observation_id "
            "WHERE a.address=? AND a.ended_at IS NULL "
            "ORDER BY ROW_NUMBER() OVER (PARTITION BY i.device_id ORDER BY a.last_seen DESC,a.id),"
            "a.last_seen DESC,a.id",
            (row["address"],)))
        examples.append({
            "address": row["address"], "reason": f"{row['devices']} devices currently hold this address.",
            "assignments": [{"device": read.device(item["device_id"]), "interface_id": item["interface_id"],
                             "assignment_id": item["assignment_id"], "last_seen": item["last_seen"],
                             "evidence": _cited(item)} for item in held],
            "omitted_assignment_count": total - len(held), "supporting_records": records})
    return _finding("address_conflicts", count, examples)


def _field_conflicts(read: _Read) -> dict:
    cte, bindings = selection_cte(read.now, read.policy.stale_after_days)
    rows, count = read.page(read.rows(
        cte + "SELECT c.subject_kind,c.entity_id,c.field,d.id AS device_id FROM canonical c "
        "LEFT JOIN interfaces i ON c.subject_kind='interface' AND i.id=c.entity_id "
        "JOIN devices d ON d.id=COALESCE(i.device_id,c.entity_id) "
        "WHERE c.conflict=1 AND c.subject_kind IN ('device','interface') AND d.retired=0 "
        "ORDER BY d.id,c.subject_kind,c.entity_id,c.field", bindings))
    examples = []
    for row in rows:
        cte, bindings = selection_cte(read.now, read.policy.stale_after_days,
                                      subject=(row["subject_kind"], row["entity_id"]), field=row["field"])
        chosen, total, records = read.conflict(read.rows(
            cte + "SELECT *,? AS device_id FROM chosen ORDER BY "
            "ROW_NUMBER() OVER (PARTITION BY value_json ORDER BY observed_at DESC,id),observed_at DESC,id",
            (*bindings, row["device_id"])))
        examples.append({
            "device": read.device(row["device_id"]), "field": row["field"],
            "interface_id": row["entity_id"] if row["subject_kind"] == "interface" else None,
            "reason": f"{total} equally ranked records do not all give the same value.",
            "evidence": [_cited(item) for item in chosen], "omitted_evidence_count": total - len(chosen),
            "supporting_records": records})
    return _finding("field_conflicts", count, examples)


def _owners(read: _Read, sql: str, bindings: tuple | dict) -> dict:
    """List the devices that share an identifier, each with the record that gives it to that device."""
    rows, total, records = read.conflict(read.rows(sql, bindings))
    return {"devices": [{**read.device(row["device_id"]), "evidence": _cited(row) if row["id"] else None}
                        for row in rows], "omitted_device_count": total - len(rows), "supporting_records": records}


# The best record of :mac on each device: on an interface that has it or an address of one.
_MAC_OWNERS = """SELECT * FROM (
    SELECT o.*,i.device_id,ROW_NUMBER() OVER (PARTITION BY i.device_id
      ORDER BY o.qualified DESC,o.observed_at DESC,o.id) AS position
    FROM interfaces i LEFT JOIN observations o ON o.subject_kind IN ('interface','address')
      AND o.entity_id IN (SELECT i.id UNION ALL SELECT a.id FROM addresses a WHERE a.interface_id=i.id)
      AND (o.subject_anchor=:anchor OR (o.field='mac_address' AND o.value_json=:value))
    WHERE i.mac_address=:mac)
  WHERE position=1 ORDER BY device_id"""


def _mac_conflicts(read: _Read) -> dict:
    rows, count = read.page(read.rows(
        "SELECT i.mac_address,COUNT(DISTINCT i.device_id) AS devices FROM interfaces i "
        "JOIN devices d ON d.id=i.device_id WHERE i.mac_address IS NOT NULL "
        "GROUP BY i.mac_address HAVING devices>1 AND MIN(d.retired)=0 ORDER BY i.mac_address"))
    return _finding("mac_conflicts", count, [{
        "mac_address": row["mac_address"], "reason": f"{row['devices']} devices have an interface with this MAC.",
        **_owners(read, _MAC_OWNERS, {
            "mac": row["mac_address"], "value": encode(row["mac_address"]),
            "anchor": encode({"kind": "mac", "value": row["mac_address"], "policy_context": None})})}
        for row in rows])


def _alias_conflicts(read: _Read) -> dict:
    # The same anchors that inspection requires to be unique in their own profile.
    anchors = ("FROM aliases a JOIN observations o ON o.id=a.observation_id JOIN devices d ON d.id=a.device_id "
               "WHERE (o.confidence='user_supplied' OR (o.confidence='observed' AND o.qualified=1))")
    rows, count = read.page(read.rows(
        "SELECT a.policy_context,a.alias,COUNT(DISTINCT a.device_id) AS devices " + anchors +
        " GROUP BY a.policy_context,a.alias HAVING devices>1 AND MIN(d.retired)=0 ORDER BY a.alias,a.policy_context"))
    return _finding("ssh_alias_conflicts", count, [{
        "alias": row["alias"], "local_policy_context": row["policy_context"] == read.context,
        "reason": f"{row['devices']} devices are mapped to this alias.",
        **_owners(read, "SELECT o.*,a.device_id " + anchors + " AND a.policy_context=? AND a.alias=? "
                  "ORDER BY a.device_id", (row["policy_context"], row["alias"]))} for row in rows])


def _unresolved_reason(row, candidates: list) -> str:
    if row["subject_type"] == "host":
        return "The run could not tie the host it ran on to one device."
    if candidates:
        return "Recorded devices match, but nothing proves which one this is. An IP address alone never does."
    if row["subject_type"] == "address":
        return "Only an IP address was recorded, without a MAC. An address alone identifies no device."
    return "The MAC is private, shared or ambiguous, so it identifies no device."


def _identity_query(read: _Read, original) -> dict | None:
    """Explain the record itself or, if that would refuse, open its run's summary, which only counts candidates."""
    summary = _run_summary(original["batch_id"])
    if original["subject_kind"] == "address":
        summary["address"] = json.loads(original["value_json"])["address"]
    return read.offer({"view": "unresolved", "evidence_id": original["id"]}) or read.offer(summary)


def _unreadable_receipt(read: _Read) -> str | None:
    """The run to name after a failed read, or None if no receipt explains it or no time is left."""
    try:
        return next((row["batch_id"] for row in read.rows(_UNREADABLE_RECEIPT)), None)
    except (sqlite3.Error, ValueError):
        return None


def _unresolved(read: _Read) -> dict:
    """Report unidentified evidence; if a saved receipt makes that fail, say whose it is."""
    try:
        return _unidentified(read)
    except (sqlite3.OperationalError, json.JSONDecodeError) as error:
        batch = _unreadable_receipt(read)
        if batch is None:
            raise
        raise ReceiptError(batch) from error


def _unidentified(read: _Read) -> dict:
    """Count what is still unidentified now, separately from ordinary unstable host interfaces."""
    tally: dict[str, int] = dict.fromkeys(("directly_observed_count", "cached_only_count", "stale_evidence_count",
                                           "address_on_record_count", "ordinary_host_interface_count"), 0)

    def unidentified() -> Iterator:
        for row in read.rows(_UNRESOLVED):
            if row["host_interface"]:
                tally["ordinary_host_interface_count"] += 1
                continue
            tally["directly_observed_count" if row["direct"] else "cached_only_count"] += 1
            tally["stale_evidence_count"] += row["latest_observed_at"] < read.cutoff
            tally["address_on_record_count"] += row["on_record"]
            yield row
    rows, count = read.page(unidentified())
    examples = []
    for row in rows:
        candidates = json.loads(row["candidates"])
        original, = read.rows("SELECT * FROM observations WHERE id=?", (row["evidence_id"],))
        examples.append({
            "subject": {"kind": row["subject_type"], "value": row["subject"]},
            "reason": _unresolved_reason(row, candidates),
            "scope_name": row["scope_name"], "local_policy_context": row["policy_context"] == read.context,
            "observation_count": row["observation_count"], "latest_observed_at": row["latest_observed_at"],
            "directly_observed": bool(row["direct"]), "address_on_record": bool(row["on_record"]),
            "candidate_device_ids": candidates[:read.limit],
            "omitted_candidate_count": max(0, len(candidates) - read.limit),
            "evidence": _cited(original),
            "evidence_query": _identity_query(read, original)})
    return _finding("unresolved_identities", count, examples, breakdown=tally)


def _shortfalls(read: _Read, run) -> list[dict]:
    if run["completion"] == "complete":
        return []
    return [dict(row) for row in read.rows(
        "SELECT outcome,diagnostic_code,COUNT(*) AS check_count FROM probes WHERE batch_id=? AND outcome<>'success' "
        f"AND diagnostic_code NOT IN ({','.join('?' for _ in NOT_SHORTFALLS)}) "
        "GROUP BY outcome,diagnostic_code ORDER BY check_count DESC,outcome,diagnostic_code",
        (run["id"], *NOT_SHORTFALLS))]


def _coverage_state(read: _Read, run, shortfalls: list[dict]) -> str:
    """Give one granted scope exactly one state, the first that limits what is known."""
    if run is None:
        return "never_collected"
    if run["ended_at"] > timestamp(read.now):
        return "future_run"
    if run["completion"] == "failed" or shortfalls:
        return run["completion"]
    if run["ended_at"] < read.cutoff:
        return "outdated"
    if run["collector"] == "ping" and run["completion"] == "complete" and not run["covered"]:
        return "coverage_not_recorded"
    if not run["applied"]:
        return "awaiting_reconciliation"
    return "current" if run["completion"] == "complete" else "current_except_excluded"


def _run_summary(batch: str) -> dict:
    """The batch summary reports this run's probe outcomes, also when it found nothing."""
    return {"view": "unresolved", "batch_id": batch, "summary": True}


def _scope_example(read: _Read, scope: tuple, run, state: str, reason: str, shortfalls: list[dict]) -> dict:
    return {**dict(zip(("collector", "scope_name", "scope_value"), scope, strict=True)),
            "state": state, "reason": reason,
            "latest_run": {"batch_id": run["id"], "applied": bool(run["applied"]),
                           **{key: run[key] for key in ("started_at", "ended_at", "completion")}} if run else None,
            "shortfalls": shortfalls[:read.limit], "omitted_shortfall_count": max(0, len(shortfalls) - read.limit),
            "evidence_query": read.offer(_run_summary(run["id"])) if run else {"view": "status"}}


def _collection(read: _Read) -> dict:
    """Judge only scopes that this profile may collect now, from only its own runs.

    Each scope has one coverage state. Its latest run is also counted once if it is unapplied.
    """
    runs = {(row["collector"], row["scope_name"], row["scope_value"]): row
            for row in read.rows(_LATEST_RUNS, (read.context, 1))}
    scopes = sorted(reconciliation_scopes(read.policy))
    counts: dict[str, int] = dict.fromkeys(COVERAGE, 0)
    entries: dict[str, list] = {name: [] for name in ("incomplete_coverage", "unknown_coverage", "unapplied_runs")}
    for scope in scopes:
        run = runs.get(scope)
        shortfalls = _shortfalls(read, run) if run else []
        state = _coverage_state(read, run, shortfalls)
        counts[state] += 1
        name, reason = COVERAGE[state]
        if name is not None:
            entries[name].append((scope, run, state, reason, shortfalls))
        if run is not None and not run["applied"]:
            entries["unapplied_runs"].append((scope, run, state, UNAPPLIED, shortfalls))
    findings = []
    for name, items in entries.items():
        rows, count = read.page(items)
        findings.append(_finding(name, count, [_scope_example(read, *item) for item in rows]))
    return {"scope": "This profile only: the latest LAN or SSH run of each scope its current policy lets it collect.",
            "scope_count": len(scopes), "state_counts": counts,
            "recorded_scopes_without_current_grant_count": len(runs.keys() - set(scopes)),
            "note": None if scopes else "This profile may not collect LAN or SSH evidence, so it has no coverage of "
                                        "its own. Shared history does not change that.",
            "findings": findings}


def _other_profiles(read: _Read) -> dict:
    """Show other profiles' runs as history. Their policy, and so their coverage, is unknown here."""
    completions: dict[str, int] = dict.fromkeys(("complete", "partial", "failed"), 0)

    def tallied() -> Iterator:
        for row in read.rows(_LATEST_RUNS, (read.context, 0)):
            completions[row["completion"]] += 1
            yield row
    rows, count = read.page(tallied())
    return {"count": count, "unit": "collection scopes of other profiles", "latest_completion_counts": completions,
            "meaning": "Read-only history. It is no coverage for this profile and permits no collection or "
                       "reconciliation. Ordinary ping runs are stored as partial, because network and broadcast "
                       "addresses are never checked.",
            "examples": [{**{key: row[key] for key in ("collector", "scope_name", "scope_value", "completion",
                                                       "ended_at")},
                          "batch_id": row["id"], "applied": bool(row["applied"]),
                          "evidence_query": read.offer(_run_summary(row["id"]))}
                         for row in rows],
            "omitted_count": count - len(rows)}


def _report(read: _Read) -> dict:
    counts, stale = _stale(read)
    shared = [stale, _address_conflicts(read), _field_conflicts(read), _mac_conflicts(read), _alias_conflicts(read),
              _unresolved(read)]
    others, collection = _other_profiles(read), _collection(read)
    findings = shared + collection["findings"]
    return {"view": "health", "as_of": timestamp(read.now), "stale_after_days": read.policy.stale_after_days,
            "stale_before": read.cutoff,
            "needs_attention": [item["finding"] for item in findings if item["count"]],
            "shared_history": {
                "scope": "Every record in the selected store, including those of other profiles that share it.",
                "device_count": sum(counts.values()), "device_status_counts": counts,
                "findings": shared, "other_profile_runs": others},
            "collection": collection,
            "completeness": "Findings can overlap, so do not add their counts. No finding means that none is recorded, "
                            "not that the network is healthy or fully known.",
            "not_included": {
                "next hops of SSH routes": {"view": "topology"},
                "doubts about one device's links": {"view": "connections", "device_id": "DEVICE_ID"},
                "TCP/UDP endpoint results": {"view": "endpoints"}},
            "authority": "Nothing here permits an action. view=status lists what this profile may do now.",
            "limit": read.limit, "offset": read.offset,
            "has_more": max(item["count"] for item in (*findings, others)) > read.offset + read.limit,
            "discovery_performed": False,
            "reachability": "historical evidence only; current reachability not established"}


def query_health(policy: Policy, params: dict, now: datetime) -> dict:
    """Read one snapshot within one deadline; a missing store is empty, never created."""
    deadline = time.monotonic() + policy.limits.operation_timeout_seconds
    page = (policy, now, params["limit"], params["offset"])
    if not policy.database.exists():
        return _report(_Read(None, *page))
    with Store(policy, deadline=deadline) as store, store.snapshot():
        result = _report(_Read(store, *page))
        response_json(result, policy.limits.output_bytes)
        store.check_deadline()
        return result
