# SPDX-License-Identifier: GPL-3.0-or-later
"""Explain which stored devices one original observation could belong to; read-only.

Candidates come from the interface, alias and address records reconciliation uses.
Only a saved reconciliation establishes identity: nothing here links, stores or
remembers an answer. An address, hostname or unstable MAC can suggest a device but
never identifies one.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json

from .batches import reconciliation_scopes
from .errors import RequestError
from .facts import freshness, selected_facts
from .identity import mac_address
from .ssh_identity import resolve_in_store
from .storage import Store, encode

MAX_INSPECTIONS = 5
ASSESSMENTS = ("meets_identity_rule", "corroborated", "weak", "contradicted")
STATUS = {
    "established": "A saved reconciliation identified this observation; established names the device.",
    "supported_candidate": "One device fits the stored evidence best. This is an inference: nothing is linked.",
    "no_safe_match": "Stored evidence suggests devices but cannot safely single one out. Nothing is linked.",
    "no_candidate": "No stored device matches. That does not prove this is a new device."}
SUPPORT = {
    "universal_mac": "The observed universal MAC is recorded on this device.",
    "unstable_mac": "The observed MAC is recorded on this device, but it is private/randomized or otherwise "
                    "not a stable identity.",
    "ssh_alias": "The inspected SSH alias is associated with this device.",
    "address": "The observed address is recorded on this device. Addresses are reused, so this never identifies it.",
    "hostname": "The same inspection reported this device's recorded hostname. Hostnames are not unique."}
CONTRADICTION = {
    "universal_mac": "The observed universal MAC is recorded on another device.",
    "unstable_mac": "The observed MAC is recorded on another device.",
    "ssh_alias": "The inspected SSH alias is associated with another device.",
    "address": "The observed address is also recorded on another device."}


@dataclass(frozen=True)
class Signals:
    """Stored records matching one observation's identifiers, before any judgement."""
    mac: str | None
    stable: bool
    repeated_in_batch: bool
    interfaces: list
    aliases: list
    assignments: list
    hostname: str | None
    hostname_devices: list

    @property
    def mac_kind(self) -> str:
        return "universal_mac" if self.stable else "unstable_mac"


def _rows(store: Store, sql: str, bindings: tuple) -> list:
    """Refuse an oversized match instead of hiding candidates or conflicts."""
    maximum = store.policy.limits.result_count
    rows = store.connection.execute(sql + " LIMIT ?", (*bindings, maximum + 1)).fetchall()
    if len(rows) > maximum:
        raise ValueError("identity candidates exceed configured detail bound")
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
    ssh = batch["collector"] == "ssh"
    # Same association rule as ssh_identity, in the observation's own origin context.
    aliases = _rows(store, "SELECT a.device_id,a.observation_id FROM aliases a JOIN observations o "
                    "ON o.id=a.observation_id WHERE a.policy_context=? AND a.alias=? AND (o.confidence='user_supplied' "
                    "OR (o.confidence='observed' AND o.qualified=1)) ORDER BY a.device_id",
                    (batch["policy_context"], batch["scope_value"])) if ssh else []
    assignments = [{**dict(row), "timing": _timing(row, observed)} for row in _rows(
        store, "SELECT a.id,a.observation_id,a.first_seen,a.last_seen,a.ended_at,i.device_id,i.mac_address "
        "FROM addresses a JOIN interfaces i ON i.id=a.interface_id WHERE a.address=? ORDER BY i.device_id,a.id",
        (item["address"],))] if item["address"] else []
    hostname, hostname_devices = _hostname(store, batch["id"], now) if ssh else (None, [])
    return Signals(mac, stable, names > 1, interfaces, aliases, assignments, hostname, hostname_devices)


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


def _hostname(store: Store, batch: str, now: datetime) -> tuple[str | None, list]:
    """One inspection describes one host; use its hostname only when it is unambiguous."""
    reported = _rows(store, "SELECT DISTINCT value_json FROM observations WHERE batch_id=? AND entity_id IS NULL "
                     "AND subject_kind='device' AND field='hostname'", (batch,))
    if len(reported) != 1:
        return None, []
    devices = []
    for row in _rows(store, "SELECT DISTINCT entity_id FROM observations WHERE subject_kind='device' "
                     "AND field='hostname' AND value_json=? AND entity_id IS NOT NULL ORDER BY entity_id",
                     (reported[0]["value_json"],)):
        fact = _selected(store, row["entity_id"], "hostname", now)
        if fact["value"] is not None and encode(fact["value"]) == reported[0]["value_json"]:
            devices.append({"device_id": row["entity_id"], "observation_id": fact["evidence"][0]["id"]})
    return json.loads(reported[0]["value_json"]), devices


def _evidence(store: Store, observation: str | None) -> dict | None:
    """Point at stored evidence and its origin instead of embedding another payload."""
    row = store.connection.execute(
        "SELECT o.id AS evidence_id,o.batch_id,b.policy_context,b.scope_name,o.source,o.confidence,o.evidence_kind,"
        "o.qualified,o.observed_at FROM observations o LEFT JOIN batches b ON b.id=o.batch_id WHERE o.id=?",
        (observation,)).fetchone()
    return {**dict(row), "qualified": bool(row["qualified"])} if row else None


def _mac_evidence(store: Store, interface: str, anchor: str, mac: str) -> dict | None:
    row = store.connection.execute(
        "SELECT o.id FROM observations o WHERE (o.subject_kind='interface' AND o.entity_id=? AND (o.subject_anchor=? "
        "OR (o.field='mac_address' AND o.value_json=?))) OR (o.subject_kind='address' AND o.subject_anchor=? "
        "AND o.entity_id IN (SELECT id FROM addresses WHERE interface_id=?)) ORDER BY o.observed_at DESC,o.id LIMIT 1",
        (interface, anchor, encode(mac), anchor, interface)).fetchone()
    return _evidence(store, row["id"] if row else None)


def _supports(store: Store, item: dict, signals: Signals) -> dict[str, list]:
    """Group matching records by device. A former address holder is listed without support."""
    found = {}
    def add(device, kind, evidence, **detail):
        found.setdefault(device, []).append(
            {"signal": kind, "meaning": SUPPORT[kind], **detail, "evidence": evidence})
    for row in signals.interfaces:
        add(row["device_id"], signals.mac_kind, interface_id=row["id"], evidence=_mac_evidence(
            store, row["id"], encode(item["subject_anchor"]), signals.mac))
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
        raise ValueError("identity candidates exceed configured detail bound")
    return found


def _holders(signals: Signals) -> dict[str, set]:
    """Devices holding each identifier; an assignment ended before the observation holds nothing."""
    return {signals.mac_kind: {row["device_id"] for row in signals.interfaces},
            "ssh_alias": {row["device_id"] for row in signals.aliases},
            "address": {row["device_id"] for row in signals.assignments
                        if row["timing"] != "ended_before_observation"}}


def _contradictions(store: Store, signals: Signals, device: str, current: dict) -> list[dict]:
    holders = _holders(signals)
    result = [{"reason": kind + "_on_other_device", "meaning": CONTRADICTION[kind],
               "device_ids": sorted(devices - {device})}
              for kind, devices in holders.items() if devices - {device}]
    own = [row for row in signals.assignments if row["device_id"] == device]
    if own and device not in holders["address"]:
        result += [{"reason": "address_ended_before_observation",
                    "meaning": "This device's assignment of the address had ended before the observation.",
                    "assignment_id": row["id"], "ended_at": row["ended_at"],
                    "evidence": _evidence(store, row["observation_id"])} for row in own]
    recorded = sorted({row["mac_address"] for row in own if row["mac_address"]
                       and row["timing"] != "ended_before_observation"} - {signals.mac})
    if signals.mac and not signals.interfaces and recorded:
        result.append({"reason": "different_mac", "recorded_mac_addresses": recorded,
                       "meaning": "This device's interface at the address has a different MAC. A private MAC can "
                                  "change, so this counts against the match without ruling it out."})
    if signals.hostname and current["hostname"] and current["hostname"] != signals.hostname:
        result.append({"reason": "different_hostname", "reported_hostname": signals.hostname,
                       "meaning": "The same inspection reported a hostname other than this device's recorded one."})
    if current["status"] == "retired":
        result.append({"reason": "device_retired", "meaning": "An operator retired this device."})
    return result


def _rule(item: dict, signals: Signals) -> tuple[bool, str | None]:
    """Whether reconciliation's rules can identify this subject, and which stored device they name.

    LAN evidence needs one unshared universal MAC. SSH evidence belongs to the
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


def _candidates(store: Store, item: dict, signals: Signals, named: str | None, now: datetime) -> list[dict]:
    result = []
    for device, supports in _supports(store, item, signals).items():
        current = _current(store, signals, device, now)
        contradictions = _contradictions(store, signals, device, current)
        result.append({"device_id": device, "established": False,
                       "assessment": _assessment(supports, contradictions, device == named),
                       "supports": supports, "contradictions": contradictions, "current": current})
    return sorted(result, key=lambda entry: (ASSESSMENTS.index(entry["assessment"]), entry["device_id"]))


def _missing(item: dict, signals: Signals, usable: bool) -> list[dict]:
    """Name what the existing rules still need; never suggest that more weak evidence is enough."""
    identity = (
        ("universal_mac", item["subject_anchor"]["kind"] == "unresolved",
         "The observation reported no MAC. An address alone cannot identify a device."),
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


def _inspectable(store: Store, device: str) -> bool:
    try:
        resolve_in_store(store, device)
    except RequestError:
        return False
    return True


def _optional_actions(store: Store, item: dict, signals: Signals, candidates: list) -> list[dict]:
    """Supported ways to learn more. Each is a separate explicit request under current policy."""
    batch, result = item["batch"], []
    if len(_current_holders(signals)) > 1:
        result.append({"action": "review_address_assignments", "effect": "read_only", "tool": "network_query",
                       "parameters": {"address": item["address"]}, "why":
                       "Several devices currently hold this address. If you know one no longer uses it, end that "
                       "assignment with the local CLI end-address command."})
    inspectable = [entry["device_id"] for entry in candidates if _inspectable(store, entry["device_id"])]
    result += [{"action": "inspect_candidate", "effect": "collects", "tool": "network_inspect",
                "parameters": {"target": device}, "why":
                "Reports the addresses and MACs this device has now. It does not show who sent the older observation."}
               for device in inspectable[:MAX_INSPECTIONS]]
    if (batch["local_policy_context"] and batch["collector"] == "ping" and signals.mac is None
            and any(network.passive and (network.name, network.cidr) == (batch["scope_name"], batch["scope_value"])
                    for network in store.policy.networks)):
        result.append({"action": "collect_neighbor_macs", "effect": "collects", "tool": "network_discover",
                       "parameters": {"network": batch["scope_name"], "mode": "passive"}, "why":
                       "This host's neighbor cache may hold a MAC for the address. A result is new evidence; "
                       "it does not relabel this observation."})
    return result


def _next_actions(store: Store, item: dict, signals: Signals, candidates: list, status: str) -> list[dict]:
    """Order supported choices; without one well-supported device, doing nothing comes first."""
    usable, named = _rule(item, signals)
    apply = _reconcile_action(store, item, usable, named)
    options = _optional_actions(store, item, signals, candidates)
    leave = [{"action": "leave_unresolved", "effect": "none", "why":
              "A supported outcome. The observation stays stored with its provenance and is not linked to any device."}]
    if apply and candidates and not named and item["batch"]["collector"] == "ssh":
        # An unassociated alias would duplicate a host the operator may already have.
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
        current = _current(store, signals, device, now)
        return {"status": "established", "meaning": STATUS["established"], "established": {
                    **established, "current": current,
                    "contradictions": _contradictions(store, signals, device, current)},
                "candidates": [], "missing": [], "next_actions": [
                    {"action": "read_device", "effect": "read_only", "tool": "network_query",
                     "parameters": {"device_id": device}, "why": "Shows the device's present inventory record."}]}
    usable, named = _rule(item, signals)
    candidates = _candidates(store, item, signals, named, now)
    status = _status(candidates)
    return {"status": status, "meaning": STATUS[status], "established": None, "candidates": candidates,
            "missing": _missing(item, signals, usable),
            "next_actions": _next_actions(store, item, signals, candidates, status)}
