# SPDX-License-Identifier: GPL-3.0-or-later
"""Explain which stored devices one original observation could belong to; read-only.

Candidates come from the interface, alias and address records reconciliation uses.
Only a saved reconciliation establishes identity: nothing here links, stores or
remembers an answer. An address, hostname or unstable MAC can suggest a device but
never identifies one. Private addresses repeat, so an address counts only when it was
recorded in the observation's own scope; other assignment evidence is sampled as context.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json

from .batches import reconciliation_scopes
from .errors import BoundsError, RequestError
from .facts import freshness, selected_facts
from .identity import mac_address
from .ssh_identity import AliasBoundError, mapped_alias
from .storage import Store, encode

MAX_ACCESS_REVIEWS = 5
MAX_ADDRESS_CONTEXT = 5
# One profile's named network or inspected alias; anything looser cannot prove the same network.
SAME_SCOPE = "b.policy_context=? AND b.scope_kind=? AND b.scope_name=? AND b.scope_value=?"
ASSESSMENTS = ("meets_identity_rule", "corroborated", "weak", "contradicted")
STATUS = {
    "established": "A saved reconciliation identified this observation; established names the device.",
    "supported_candidate": "One device fits the stored evidence best. This is an inference: nothing is linked.",
    "no_safe_match": "Stored evidence suggests devices but cannot safely single one out. Nothing is linked.",
    "no_candidate": "No stored device matches on evidence that counts here. "
                    "That does not prove this is a new device."}
SUPPORT = {
    "universal_mac": "The observed universal MAC is recorded on this device.",
    "local_host": "The same local collection reports another interface that is recorded on this device.",
    "unstable_mac": "The observed MAC is recorded on this device, but it is private/randomized or otherwise "
                    "not a stable identity.",
    "ssh_alias": "The inspected SSH alias is associated with this device.",
    "address": "The observed address is recorded on this device in the same network or inspection scope. "
               "Addresses are reused, so this never identifies it.",
    "hostname": "The same inspection reported this device's recorded hostname. Hostnames are not unique."}
CONTRADICTION = {
    "universal_mac": "The observed universal MAC is recorded on another device.",
    "unstable_mac": "The observed MAC is recorded on another device.",
    "local_host": "The same local collection reports an interface that is recorded on another device.",
    "ssh_alias": "The inspected SSH alias is associated with another device.",
    "address": "The observed address is also recorded on another device in the same scope."}


@dataclass(frozen=True)
class Signals:
    """Stored records matching one observation's identifiers, before any judgement."""
    mac: str | None
    stable: bool
    repeated_in_batch: bool
    interfaces: list
    local_host: list
    aliases: list
    assignments: list
    hostname: str | None
    hostname_observation: str | None
    hostname_devices: list

    @property
    def mac_kind(self) -> str:
        return "universal_mac" if self.stable else "unstable_mac"


def _rows(store: Store, sql: str, bindings: tuple) -> list:
    """Refuse an oversized match instead of hiding candidates or conflicts."""
    maximum = store.policy.limits.result_count
    rows = store.connection.execute(sql + " LIMIT ?", (*bindings, maximum + 1)).fetchall()
    if len(rows) > maximum:
        raise BoundsError("identity candidates exceed configured detail bound")
    return rows


def _signals(store: Store, item: dict, now: datetime) -> Signals:
    anchor, batch, observed = item["subject_anchor"], item["batch"], item["observed_at"]
    mac, stable = mac_address(anchor["value"]) if anchor["kind"] == "mac" else (None, False)
    names = store.connection.execute(
        "SELECT COUNT(DISTINCT value_json) FROM observations WHERE batch_id=? AND entity_id IS NULL "
        "AND subject_kind='interface' AND field='name' AND subject_anchor=?",
        (batch["id"], encode(anchor))).fetchone()[0] if mac else 0
    interfaces = _rows(store, "SELECT id,device_id FROM interfaces WHERE mac_address=? ORDER BY device_id,id",
                       (mac,)) if mac else []
    new_local = item["evidence_kind"] == "local_interface" and stable and names <= 1 and not interfaces
    ssh = batch["collector"] == "ssh"
    # Same association rule as ssh_identity, in the observation's own origin context.
    aliases = _rows(store, "SELECT a.device_id,a.observation_id FROM aliases a JOIN observations o "
                    "ON o.id=a.observation_id WHERE a.policy_context=? AND a.alias=? AND (o.confidence='user_supplied' "
                    "OR (o.confidence='observed' AND o.qualified=1)) ORDER BY a.device_id",
                    (batch["policy_context"], batch["scope_value"])) if ssh else []
    assignments = [{**row, "timing": _timing(row, observed)} for row in _assignments(store, item)]
    return Signals(mac, stable, names > 1, interfaces, _local_host(store, batch["id"]) if new_local else [],
                   aliases, assignments, *(_hostname(store, batch["id"], now) if ssh else (None, None, [])))


def _scope(batch: dict) -> tuple[str, str, str, str]:
    return batch["policy_context"], batch["scope_kind"], batch["scope_name"], batch["scope_value"]


def _assignments(store: Store, item: dict) -> list[dict]:
    """Assignments of the observed address recorded in the observation's own scope.

    One assignment row can collect evidence from several networks, so its times and
    evidence are taken from this scope's attached copies, not from the shared row.
    """
    if not item["address"]:
        return []
    return [dict(row) for row in _rows(
        store, "SELECT * FROM (SELECT a.id,a.interface_id,a.ended_at,i.device_id,i.mac_address,"
        "o.id AS observation_id,MIN(o.observed_at) OVER own AS first_seen,MAX(o.observed_at) OVER own AS last_seen,"
        "ROW_NUMBER() OVER (PARTITION BY a.id ORDER BY o.observed_at DESC,o.rowid DESC) AS seq "
        "FROM addresses a JOIN interfaces i ON i.id=a.interface_id "
        "JOIN observations o ON o.subject_kind='address' AND o.entity_id=a.id JOIN batches b ON b.id=o.batch_id "
        "WHERE a.address=? AND " + SAME_SCOPE + " WINDOW own AS (PARTITION BY a.id)) "
        "WHERE seq=1 ORDER BY device_id,id", (item["address"], *_scope(item["batch"])))]


def _address_context(store: Store, item: dict) -> dict:
    """Sample the observations attached to this address's assignments that _assignments leaves out.

    Each excluded observation is one record, even when its assignment also has evidence
    from the observation's own scope. The outer join keeps an assignment without any
    attached observation as one record. Sightings attached to no assignment, such as
    unreconciled or MAC-less ones, are outside both the sample and its exact omitted
    count. None of the records count, so sampling them hides no candidate or conflict.
    """
    rows, total = [], 0
    if item["address"]:
        source = (" FROM addresses a JOIN interfaces i ON i.id=a.interface_id "
                  "LEFT JOIN observations o ON o.subject_kind='address' AND o.entity_id=a.id "
                  "LEFT JOIN batches b ON b.id=o.batch_id "
                  "WHERE a.address=? AND COALESCE(NOT (" + SAME_SCOPE + "),1)")
        bindings = (item["address"], *_scope(item["batch"]))
        total = store.connection.execute("SELECT COUNT(*)" + source, bindings).fetchone()[0]
        rows = store.connection.execute(
            "SELECT i.device_id,a.id AS assignment_id,a.ended_at,b.id AS batch_id,"
            "COALESCE(o.id,a.observation_id) AS evidence_id" + source +
            " ORDER BY a.ended_at IS NOT NULL,COALESCE(o.observed_at,a.last_seen) DESC,a.id,o.id LIMIT ?",
            (*bindings, min(MAX_ADDRESS_CONTEXT, store.policy.limits.result_count))).fetchall()
    records = [{**{key: row[key] for key in ("device_id", "assignment_id", "ended_at")},
                "origin": "other_scope" if row["batch_id"] else "not_recorded",
                "evidence": _evidence(store, row["evidence_id"])} for row in rows]
    return {"meaning": "A sample of other observations attached to stored assignments of this address, from another "
                       "profile, network or inspection (other_scope) or without a recorded network (not_recorded). An "
                       "assignment with no attached observation is one record. They may describe a different network, "
                       "so they neither support nor contradict any device here. Sightings not attached to an "
                       "assignment, such as unreconciled ones, are neither shown nor counted in omitted_count.",
            "records": records, "omitted_count": total - len(rows)}


def _local_host(store: Store, batch: str) -> list:
    """Devices this batch's own interfaces already identify, by the rule in reconcile._local_identity.

    One device means reconciliation adds the batch's new local interfaces to it.
    """
    return _rows(store, "SELECT i.device_id,MIN(i.id) AS id,i.mac_address FROM interfaces i WHERE i.stable_mac=1 "
                 "AND i.mac_address IN (SELECT json_extract(o.subject_anchor,'$.value') FROM observations o "
                 "WHERE o.batch_id=? AND o.entity_id IS NULL AND json_extract(o.subject_anchor,'$.kind')='mac' "
                 "GROUP BY o.subject_anchor HAVING MAX(o.evidence_kind='local_interface')=1 AND COUNT(DISTINCT "
                 "CASE WHEN o.subject_kind='interface' AND o.field='name' THEN o.value_json END)<=1) "
                 "AND NOT EXISTS (SELECT 1 FROM interfaces c WHERE c.mac_address=i.mac_address AND c.id<>i.id) "
                 "GROUP BY i.device_id ORDER BY i.device_id", (batch,))


def _timing(row, observed: str) -> str:
    """Place an assignment record relative to when the observation was made."""
    if row["ended_at"] is not None and row["ended_at"] <= observed:
        return "ended_before_observation"
    if row["first_seen"] > observed:
        return "first_recorded_after_observation"
    return "spans_observation" if row["last_seen"] >= observed else "last_recorded_before_observation"


def _selected(store: Store, device: str, field: str, now: datetime) -> dict:
    facts = selected_facts(store.connection, "device", device, now, store.policy.stale_after_days,
                           store.policy.limits.result_count, field=field)
    fact = facts.get(field, {"value": None, "evidence": []})
    # One stored guess must not support or contradict another.
    inferred = any(entry["confidence"] == "inferred" for entry in fact["evidence"])
    return {"value": None, "evidence": []} if inferred else fact


def _hostname(store: Store, batch: str, now: datetime) -> tuple[str | None, str | None, list]:
    """One inspection describes one host; use its hostname only when it is unambiguous."""
    reported = _rows(store, "SELECT value_json,MIN(id) AS id FROM observations WHERE batch_id=? AND entity_id IS NULL "
                     "AND subject_kind='device' AND field='hostname' GROUP BY value_json", (batch,))
    if len(reported) != 1:
        return None, None, []
    devices = []
    for row in _rows(store, "SELECT DISTINCT entity_id FROM observations WHERE subject_kind='device' "
                     "AND field='hostname' AND value_json=? AND entity_id IS NOT NULL ORDER BY entity_id",
                     (reported[0]["value_json"],)):
        fact = _selected(store, row["entity_id"], "hostname", now)
        if fact["value"] is not None and encode(fact["value"]) == reported[0]["value_json"]:
            devices.append({"device_id": row["entity_id"], "observation_id": fact["evidence"][0]["id"]})
    return json.loads(reported[0]["value_json"]), reported[0]["id"], devices


def _evidence(store: Store, observation: str | None) -> dict | None:
    """Point at stored evidence and its origin instead of embedding another payload."""
    row = store.connection.execute(
        "SELECT o.id AS evidence_id,o.batch_id,b.policy_context,b.scope_name,o.source,o.confidence,o.evidence_kind,"
        "o.qualified,o.observed_at FROM observations o LEFT JOIN batches b ON b.id=o.batch_id WHERE o.id=?",
        (observation,)).fetchone()
    return {**dict(row), "qualified": bool(row["qualified"])} if row else None


def _mac_evidence(store: Store, interface: str, mac: str) -> dict | None:
    anchor = encode({"kind": "mac", "value": mac, "policy_context": None})
    row = store.connection.execute(
        "SELECT o.id FROM observations o WHERE (o.subject_kind='interface' AND o.entity_id=? AND (o.subject_anchor=? "
        "OR (o.field='mac_address' AND o.value_json=?))) OR (o.subject_kind='address' AND o.subject_anchor=? "
        "AND o.entity_id IN (SELECT id FROM addresses WHERE interface_id=?)) ORDER BY o.observed_at DESC,o.id LIMIT 1",
        (interface, anchor, encode(mac), anchor, interface)).fetchone()
    return _evidence(store, row["id"] if row else None)


def _supports(store: Store, signals: Signals) -> dict[str, list]:
    """Group matching records by device. A former address holder is listed without support.

    Each kind of match is already bounded; together they may still name too many devices.
    """
    found = {}
    def add(device, kind, evidence, **detail):
        found.setdefault(device, []).append(
            {"signal": kind, "meaning": SUPPORT[kind], **detail, "evidence": evidence})
    for row in signals.interfaces:
        add(row["device_id"], signals.mac_kind, _mac_evidence(store, row["id"], signals.mac), interface_id=row["id"])
    for row in signals.local_host:
        add(row["device_id"], "local_host", _mac_evidence(store, row["id"], row["mac_address"]),
            interface_id=row["id"])
    for row in signals.aliases:
        add(row["device_id"], "ssh_alias", _evidence(store, row["observation_id"]))
    for row in signals.assignments:
        found.setdefault(row["device_id"], [])
        if row["timing"] != "ended_before_observation":
            add(row["device_id"], "address", _evidence(store, row["observation_id"]), assignment_id=row["id"],
                **{key: row[key] for key in ("timing", "first_seen", "last_seen", "ended_at")})
    for row in signals.hostname_devices:
        add(row["device_id"], "hostname", _evidence(store, row["observation_id"]))
    if len(found) > store.policy.limits.result_count:
        raise BoundsError("identity candidates exceed configured detail bound")
    return found


def _cite(device: str, *records: dict | None) -> list[dict]:
    """Name the device each stored record belongs to; a record that does not exist is never made up."""
    unique = {record["evidence_id"]: {"device_id": device, **record} for record in records if record}
    return list(unique.values())


def _elsewhere(supports: dict[str, list], device: str) -> list[dict]:
    """Identifiers other devices hold, with the evidence that places them there."""
    result = []
    for kind, meaning in CONTRADICTION.items():
        held = {other: [entry["evidence"] for entry in entries if entry["signal"] == kind]
                for other, entries in sorted(supports.items()) if other != device}
        others = [other for other, records in held.items() if records]
        if others:
            result.append({"reason": kind + "_on_other_device", "meaning": meaning, "device_ids": others,
                           "evidence": [record for other in others for record in _cite(other, *held[other])]})
    return result


def _contradictions(store: Store, signals: Signals, device: str, supports: dict[str, list], current: dict,
                    now: datetime) -> list[dict]:
    result = _elsewhere(supports, device)
    own = [row for row in signals.assignments if row["device_id"] == device]
    active = [row for row in own if row["timing"] != "ended_before_observation"]
    if not active:
        result += [{"reason": "address_ended_before_observation",
                    "meaning": "This device's assignment of the address had ended before the observation.",
                    "assignment_id": row["id"], "ended_at": row["ended_at"],
                    "evidence": _cite(device, _evidence(store, row["observation_id"]))} for row in own]
    other_mac = [row for row in active if row["mac_address"] and row["mac_address"] != signals.mac]
    if signals.mac and not signals.interfaces and other_mac:
        records = [record for row in other_mac for record in (
            _evidence(store, row["observation_id"]), _mac_evidence(store, row["interface_id"], row["mac_address"]))]
        result.append({"reason": "different_mac",
                       "recorded_mac_addresses": sorted({row["mac_address"] for row in other_mac}),
                       "meaning": "This device's interface at the address has a different MAC. A private MAC can "
                                  "change, so this counts against the match without ruling it out.",
                       "evidence": _cite(device, *records)})
    if signals.hostname and current["hostname"] and current["hostname"] != signals.hostname:
        recorded = _selected(store, device, "hostname", now)["evidence"]
        result.append({"reason": "different_hostname", "reported_hostname": signals.hostname,
                       "reported_evidence_id": signals.hostname_observation,
                       "meaning": "The same inspection reported a hostname other than this device's recorded one.",
                       "evidence": _cite(device, *(_evidence(store, entry["id"]) for entry in recorded))})
    if current["status"] == "retired":
        # Retirement is an operator flag on the device, not evidence about this observation.
        result.append({"reason": "device_retired", "meaning": "An operator retired this device.", "evidence": []})
    return result


def _rule(item: dict, signals: Signals) -> tuple[bool, str | None]:
    """Whether reconciliation's rules can identify this subject, and which stored device they name.

    LAN evidence needs one unshared universal MAC. A new interface of the local host
    joins the one device its batch already identifies. SSH evidence belongs to the
    alias owner, and a MAC recorded elsewhere blocks it. (True, None) means the
    rules would record a new device.
    """
    kind, ssh = item["subject_anchor"]["kind"], item["batch"]["collector"] == "ssh"
    unusable_mac = not signals.stable or signals.repeated_in_batch or len(signals.interfaces) > 1
    if kind == "unresolved" or (kind == "mac" and unusable_mac):
        return False, None
    owners = signals.aliases if ssh else signals.interfaces
    if len(owners) > 1:
        return False, None
    if not owners and len(signals.local_host) == 1:
        owners = signals.local_host
    device = owners[0]["device_id"] if owners else None
    if ssh and signals.interfaces and signals.interfaces[0]["device_id"] != device:
        return False, None
    return True, device


def _assessment(supports: list, contradictions: list, named_by_rule: bool) -> str:
    kinds = {entry["signal"] for entry in supports}
    if named_by_rule:
        return "meets_identity_rule"
    if contradictions:
        return "contradicted"
    return "corroborated" if len(kinds) > 1 or kinds & {"universal_mac", "ssh_alias"} else "weak"


def _current(store: Store, signals: Signals, device: str, now: datetime) -> dict:
    """Present inventory state, kept apart from what the historical observation showed."""
    store.check_deadline()
    row = store.connection.execute("SELECT * FROM devices WHERE id=?", (device,)).fetchone()
    return {"name": _selected(store, device, "canonical_name", now)["value"],
            "hostname": _selected(store, device, "hostname", now)["value"],
            "status": freshness(row, now, store.policy.stale_after_days), "last_seen": row["last_seen"],
            "holds_observed_address": device in _current_holders(signals)}


def _current_holders(signals: Signals) -> set[str]:
    return {row["device_id"] for row in signals.assignments if row["ended_at"] is None}


def _candidates(store: Store, signals: Signals, named: str | None, now: datetime) -> list[dict]:
    result, supports = [], _supports(store, signals)
    for device, own in supports.items():
        current = _current(store, signals, device, now)
        contradictions = _contradictions(store, signals, device, supports, current, now)
        result.append({"device_id": device, "established": False,
                       "assessment": _assessment(own, contradictions, device == named),
                       "supports": own, "contradictions": contradictions, "current": current})
    return sorted(result, key=lambda entry: (ASSESSMENTS.index(entry["assessment"]), entry["device_id"]))


def _no_mac(item: dict) -> str:
    """Say what could still help a subject without a MAC, and which profile could supply it.

    Address support needs the observation's own address and SAME_SCOPE, which includes the
    profile. An SSH interface can lack a MAC too, but its scope is an alias, so no network
    advice fits. A local interface's name and state are separate rows without an address.
    """
    batch = item["batch"]
    meaning = "The observation reported no MAC. An address alone cannot identify a device."
    if batch["scope_kind"] != "network":
        return meaning
    if not item["address"]:
        return ("The observation reported no MAC and has no address of its own. An address in another row of the same "
                "batch does not count for this one, so later evidence at that address cannot suggest a device here.")
    meaning += (" Later evidence with a universal MAC could suggest one through the address, but never relabels this "
                "observation. It must come from the same network and the profile that collected this observation, and "
                "counts only after its own batch is reconciled. ")
    if not batch["local_policy_context"]:
        return meaning + (
            "That is another profile (batch.local_policy_context is false): evidence collected under the current "
            "profile cannot supply this support, even with the same network name and CIDR. Seeing this observation "
            "in a shared store grants no authority. Any separate collection is for the originating profile, after "
            "checking that the network's CIDR in its own configured_scopes is still batch.scope_value.")
    return meaning + (
        "Discovery selects a network by name only, and a name can be given another CIDR. Before any separate "
        "collection, check that the network's CIDR in configured_scopes (view=status) is still this observation's "
        "batch.scope_value; if not, collecting would describe a different network.")


def _missing(item: dict, signals: Signals, usable: bool) -> list[dict]:
    """Name what the existing rules still need; never suggest that more weak evidence is enough."""
    identity = (
        ("universal_mac", item["subject_anchor"]["kind"] == "unresolved", _no_mac(item)),
        ("universal_mac", signals.mac is not None and not signals.stable,
         "The observed MAC is private/randomized or otherwise not a stable identity."),
        ("unique_interface", signals.stable and (signals.repeated_in_batch or len(signals.interfaces) > 1),
         "The observed MAC belongs to several interfaces, so it cannot select one."),
        ("unique_ssh_alias", len(signals.aliases) > 1,
         "The inspected SSH alias is associated with several devices."))
    result = [{"need": need, "meaning": meaning} for need, absent, meaning in identity if absent]
    if not usable and not result:
        result.append({"need": "consistent_identity", "meaning":
                       "The inspected SSH alias and the observed MAC do not point to the same device."})
    if usable and item["application"] is None:
        result.append({"need": "reconciliation", "meaning":
                       "This batch has not been reconciled. Only the profile that collected it can apply it, "
                       "while its policy still authorizes that scope."})
    elif usable:
        result.append({"need": "later_evidence", "meaning":
                       "This batch was already reconciled and its result is never revised. Only later evidence "
                       "of the same subject can identify it."})
    if not item["qualified"]:
        result.append({"need": "direct_evidence", "meaning":
                       "This is a cached neighbor entry, not a direct response."})
    return result


def _reconcile_action(store: Store, item: dict, usable: bool, named: str | None) -> list[dict]:
    batch = item["batch"]
    scope = (batch["collector"], batch["scope_name"], batch["scope_value"])
    if (item["application"] is not None or not usable or not batch["local_policy_context"]
            or scope not in reconciliation_scopes(store.policy)):
        return []
    return [{"action": "reconcile_batch", "effect": "changes_inventory", "tool": "network_reconcile",
             "parameters": {"batch_id": batch["id"]}, "why":
             "Applies the whole saved batch with the existing identity rules, which "
             + ("name the device assessed as meets_identity_rule." if named else
                "would record a new device instead of linking a stored one.")
             + (" If you know the inspected host is a stored device, first associate the SSH alias with it "
                "using the local CLI update command." if batch["collector"] == "ssh" and not named else "")}]


def _has_inspection_alias(store: Store, device: str) -> bool:
    """Whether this device has exactly one provable, currently authorized alias.

    Without one there is no inspection access to review, and an optional action must
    not cost the answer. Other failures still refuse the query.
    """
    try:
        mapped_alias(store, device)
    except (RequestError, AliasBoundError):
        return False
    return True


def _device_query_refuses(store: Store, device: str) -> bool:
    """Whether query.device_detail already has more records of this device than it may list.

    It lists aliases from every profile sharing the store, not only the local ones that
    mapped_alias checks. Each lookup reads at most one record past the bound. False is no
    promise: the query also bounds facts, relations, address conflicts, bytes and time.
    """
    def exceeds(table: str, column: str, value: str) -> bool:
        return store.connection.execute(f"SELECT 1 FROM {table} WHERE {column}=? LIMIT 1 OFFSET ?",
                                        (value, store.policy.limits.result_count)).fetchone() is not None
    if exceeds("aliases", "device_id", device) or exceeds("interfaces", "device_id", device):
        return True
    return any(exceeds("addresses", "interface_id", row["id"])
               for row in _rows(store, "SELECT id FROM interfaces WHERE device_id=?", (device,)))


def _optional_actions(store: Store, item: dict, signals: Signals, candidates: list) -> list[dict]:
    """Read-only ways to learn more. Each is a separate explicit request under current policy.

    Advice can be followed long after this snapshot, so it names only stored records. An
    inspection target is read as an alias first, and discovery selects a network by name
    alone: by then either could reach something else. The device query matches only the ID,
    whatever aliases policy has gained. A lookup already known to refuse is left out.
    """
    result = []
    # The address query answers for every current holder on any network, or refuses for all of them.
    if len(_current_holders(signals)) > 1 and not any(
            _device_query_refuses(store, device) for device in item["current_address_candidate_device_ids"]):
        result.append({"action": "review_address_assignments", "effect": "read_only", "tool": "network_query",
                       "parameters": {"address": item["address"]}, "why":
                       "Several of these candidates currently hold this address in the observation's own scope. This "
                       "lists every device holding it, on any network. The conflict is no reason to end an assignment: "
                       "one assignment can span networks, and address_context is a sample that cannot rule that out."})
    reviewable = [entry["device_id"] for entry in candidates if _has_inspection_alias(store, entry["device_id"])
                  and not _device_query_refuses(store, entry["device_id"])]
    return result + [
        {"action": "review_inspection_access", "effect": "read_only", "tool": "network_query",
         "parameters": {"device_id": device}, "why":
         "Shows this device's SSH aliases and whether policy authorizes them now; it inspects nothing. Before "
         "any separate inspection, verify independently which host the alias reaches now. Do not use the device "
         "ID as the target: it selects another host if policy authorizes an alias with the same spelling."}
        for device in reviewable[:MAX_ACCESS_REVIEWS]]


def _next_actions(store: Store, item: dict, signals: Signals, candidates: list, status: str) -> list[dict]:
    """Order supported choices; without one well-supported device, doing nothing comes first."""
    usable, named = _rule(item, signals)
    apply = _reconcile_action(store, item, usable, named)
    options = _optional_actions(store, item, signals, candidates)
    leave = [{"action": "leave_unresolved", "effect": "none", "why":
              "A supported outcome. The observation stays stored with its provenance and is not linked to any device."}]
    if apply and candidates and not named and (item["batch"]["collector"] == "ssh" or signals.local_host):
        # An unassociated alias or a split local host would duplicate a device the operator may already have.
        return leave + apply + options
    return apply + (options + leave if apply or status == "supported_candidate" else leave + options)


def _established(item: dict) -> dict | None:
    """Accept only the identity states saved reconciliations already produced."""
    if item["identity_state"] not in {"resolved_in_batch", "subsequently_resolved"}:
        return None
    source = item["lineage"] or {**item["application"], "resolved_device_ids": item["resolved_device_ids"]}
    return {"device_id": source["resolved_device_ids"][0], "identity_state": item["identity_state"],
            "application": {key: source[key] for key in ("id", "batch_id", "applied_at")}}


def _status(candidates: list) -> str:
    if not candidates:
        return "no_candidate"
    supported = [entry for entry in candidates if entry["assessment"] in {"meets_identity_rule", "corroborated"}]
    return "supported_candidate" if len(supported) == 1 else "no_safe_match"


def identify(store: Store, item: dict, now: datetime) -> dict:
    """Judge one unresolved-view evidence item inside the caller's read snapshot."""
    signals = _signals(store, item, now)
    established = _established(item)
    if established:
        device = established["device_id"]
        current, supports = _current(store, signals, device, now), _supports(store, signals)
        return {"status": "established", "meaning": STATUS["established"], "established": {
                    **established, "current": current,
                    "contradictions": _contradictions(store, signals, device, supports, current, now)},
                "candidates": [], "address_context": _address_context(store, item),
                "missing": [], "next_actions": [] if _device_query_refuses(store, device) else [
                    {"action": "read_device", "effect": "read_only", "tool": "network_query",
                     "parameters": {"device_id": device}, "why": "Shows the device's present inventory record."}]}
    usable, named = _rule(item, signals)
    candidates = _candidates(store, signals, named, now)
    status = _status(candidates)
    return {"status": status, "meaning": STATUS[status], "established": None, "candidates": candidates,
            "address_context": _address_context(store, item), "missing": _missing(item, signals, usable),
            "next_actions": _next_actions(store, item, signals, candidates, status)}
