# SPDX-License-Identifier: GPL-3.0-or-later
"""What is recorded as connected to one device, and what depends on it; read-only.

Only direct links of the selected device are read, never a peer's other links, so a
cyclic graph needs no traversal. Eligibility is the rule device details and maps use.
A dependency comes only from a relationship type that defines one. Addresses, replies
and reachability never do.
"""
from __future__ import annotations

from datetime import datetime, timedelta
import time

from .config import Policy
from .errors import RequestError
from .facts import freshness, selected_facts, selection_cte
from .storage import Store, encode, timestamp
from .topology import (ENDPOINT_KEYS, TopologySnapshot, relation_condition, route_support_withdrawn,
                       route_supported)

LABEL_FIELDS = ("canonical_name", "hostname")
RELATIONSHIPS = {
    "physical": "Recorded as a physical link. It says nothing about dependency.",
    "virtual": "Recorded as a virtual link. It says nothing about dependency.",
    "routes_via": "Logical next hop: the source is recorded as routing through the target. "
                  "Not a physical link, and no proof that traffic flows or that the target is reachable.",
    "hosted_on": "The source is recorded as hosted on the target.",
    "parent": "Recorded hierarchy. Atlas does not define which side depends on the other.",
    "bridge_member": "Recorded bridge membership. Atlas does not define which side depends on the other.",
    "unknown": "Recorded link of unknown kind."}
# The source depends on the target. Other types have no defined dependency direction.
DEPENDENCY_SCOPES = {"hosted_on": "hosting", "routes_via": "configured_routing"}
DEPENDENCIES = {
    "hosting": "The dependent is recorded as running on the other device.",
    "configured_routing": "The dependent's recorded routing uses the other device as next hop. This covers only "
                          "that routing; another path may exist."}
UNCERTAINTY = {
    "inferred": "No operator assertion or qualified observation supports this link, only inference.",
    "future_evidence": "All evidence for this link is dated after this read. Check the clocks of the profiles "
                       "that share the store.",
    "stale_evidence": "All selected evidence is older than retention.stale_after_days.",
    "route_support_withdrawn": "Collected routes once supported this link and no longer do; "
                               "only separate evidence, such as an assertion, keeps it listed.",
    "several_hosts_recorded": "The hosted device is recorded on several hosts. Atlas cannot tell which is current.",
    "mutual_hosting_recorded": "Each device is also recorded as hosted on the other.",
    "interface_not_recorded": "The interface is unknown on at least one side. No interface or address is guessed.",
    "interface_identity_uncertain": "An interface of this link has no stable MAC or shares its MAC with another one.",
    "address_ownership_conflict": "A current address on this link is also current on another device, "
                                  "possibly on a different network.",
    "peer_retired": "An operator retired the peer.",
    "peer_label_conflict": "Sources disagree about the peer's name or hostname.",
    "peer_label_shared": "Another device has the same name or hostname. Use device_id, not the label."}


def _facts(store: Store, kind: str, entity: str, fields: tuple[str, ...], now: datetime) -> dict:
    """Select canonical fields with compact provenance; conflicts keep every value."""
    result = {}
    for field in fields:
        fact = selected_facts(store.connection, kind, entity, now, store.policy.stale_after_days,
                              store.policy.limits.result_count, field=field).get(field)
        if fact:
            result[field] = {"value": fact["value"], "conflict": fact["conflict"], "evidence": [
                {key: entry[key] for key in ("id", "value", "source", "confidence", "observed_at")}
                for entry in fact["evidence"]]}
    return result


def _device(store: Store, device: str, now: datetime) -> dict:
    row = store.require("devices", device)
    return {"device_id": device, "status": freshness(row, now, store.policy.stale_after_days),
            "last_seen": row["last_seen"], "fields": _facts(store, "device", device, LABEL_FIELDS, now)}


def _mark_shared_labels(store: Store, devices: list[dict], now: datetime) -> None:
    """Mark a name or hostname that another device also has, as either label."""
    labels = {device["device_id"]: {encode(fact["value"]) for fact in device["fields"].values()
                                    if not fact["conflict"]} for device in devices}
    values = sorted(set().union(*labels.values()))
    owners = {value: set() for value in values}
    for field in LABEL_FIELDS:
        cte, bindings = selection_cte(now, store.policy.stale_after_days, field=field)
        # Two different owners are enough to know, however many devices share a label.
        for row in store.connection.execute(
                cte + "SELECT value_json,MIN(entity_id) AS first,MAX(entity_id) AS last FROM canonical "
                "WHERE subject_kind='device' AND conflict=0 AND value_json IN (" + ",".join("?" for _ in values) +
                ") GROUP BY value_json", (*bindings, *values)):
            owners[row["value_json"]].update((row["first"], row["last"]))
    for device in devices:
        device["label_shared"] = any(owners[value] - {device["device_id"]} for value in labels[device["device_id"]])


def _addresses(store: Store, interface) -> list[dict]:
    maximum = store.policy.limits.result_count
    rows = store.connection.execute(
        "SELECT a.id AS assignment_id,a.address,a.prefix_length,a.source,o.confidence,o.evidence_kind,"
        "a.first_seen,a.last_seen,a.observation_id AS evidence_id,"
        "EXISTS (SELECT 1 FROM addresses b JOIN interfaces i ON i.id=b.interface_id WHERE b.address=a.address "
        "AND b.ended_at IS NULL AND i.device_id<>?) AS ownership_conflict "
        "FROM addresses a JOIN observations o ON o.id=a.observation_id "
        "WHERE a.interface_id=? AND a.ended_at IS NULL ORDER BY a.address,a.id LIMIT ?",
        (interface["device_id"], interface["id"], maximum + 1)).fetchall()
    if len(rows) > maximum:
        raise ValueError("interface addresses exceed configured result bound")
    return [{**dict(row), "ownership_conflict": bool(row["ownership_conflict"])} for row in rows]


def _interface(store: Store, row, now: datetime) -> dict:
    """Describe one interface with its current addresses; ended ones are only counted."""
    shared = row["mac_address"] is not None and store.connection.execute(
        "SELECT 1 FROM interfaces WHERE mac_address=? AND id<>? LIMIT 1", (row["mac_address"], row["id"])).fetchone()
    ended = store.connection.execute(
        "SELECT COUNT(*) FROM addresses WHERE interface_id=? AND ended_at IS NOT NULL", (row["id"],)).fetchone()[0]
    return {"interface_id": row["id"], "mac_address": row["mac_address"],
            "identity_uncertain": not row["stable_mac"] or bool(shared),
            "fields": _facts(store, "interface", row["id"], ("name", "interface_type", "state"), now),
            "addresses": _addresses(store, row), "ended_address_count": ended}


def _evidence(store: Store, snapshot: TopologySnapshot, relation, now: datetime) -> list[dict]:
    """Cite the selected evidence, and say whether each cited route record still supports the link."""
    facts = selected_facts(store.connection, "relationship", relation["id"], now, store.policy.stale_after_days,
                           store.policy.limits.result_count, field="relationship")
    result = []
    for entry in facts.get("relationship", {"evidence": []})["evidence"]:
        item = {key: entry[key] for key in (
            "id", "source", "confidence", "qualified", "evidence_kind", "observed_at", "explanation")}
        if entry["evidence_kind"] == "configured_route":
            # An assertion on the same link keeps it listed after its routes lost support.
            original = store.connection.execute("SELECT * FROM observations WHERE id=?", (entry["id"],)).fetchone()
            item.update({key: entry["value"][key] for key in ("route_evidence_count", "evidence_query")},
                        currently_supported=route_supported(snapshot, relation, original))
        result.append(item)
    return result


def _basis(evidence: list[dict]) -> str:
    """Name the strongest selected evidence; collected links are inferences, not observations."""
    if not evidence:
        return "none"
    if any(entry["confidence"] == "user_supplied" for entry in evidence):
        return "operator_assertion"
    if any(entry["confidence"] == "observed" and entry["qualified"] for entry in evidence):
        return "direct_observation"
    return "inference"


def _hosting_doubts(store: Store, relation) -> dict[str, bool]:
    """Assertions are never withdrawn, so a moved guest keeps its old host on record."""
    if relation["relationship_type"] != "hosted_on":
        return {}
    guest, host = relation["source_device"], relation["target_device"]
    others = "SELECT 1 FROM relations WHERE relationship_type='hosted_on' AND source_device=? AND target_device"
    return {"several_hosts_recorded": store.connection.execute(
                others + "<>? LIMIT 1", (guest, host)).fetchone() is not None,
            "mutual_hosting_recorded": store.connection.execute(
                others + "=? LIMIT 1", (host, guest)).fetchone() is not None}


def _doubts(store: Store, snapshot: TopologySnapshot, relation, item: dict, now: datetime) -> list[str]:
    cutoff = timestamp(now - timedelta(days=store.policy.stale_after_days))
    evidence, peer = item["evidence"], item["peer"]
    interfaces = [side for side in (item["interface"], item["peer_interface"]) if side]
    found = {
        "inferred": item["basis"] == "inference",
        "future_evidence": not evidence,
        "stale_evidence": bool(evidence) and all(entry["observed_at"] < cutoff for entry in evidence),
        "route_support_withdrawn": route_support_withdrawn(snapshot, relation),
        **_hosting_doubts(store, relation),
        "interface_not_recorded": len(interfaces) < 2,
        "interface_identity_uncertain": any(side["identity_uncertain"] for side in interfaces),
        "address_ownership_conflict": any(
            address["ownership_conflict"] for side in interfaces for address in side["addresses"]),
        "peer_retired": peer["status"] == "retired",
        "peer_label_conflict": any(fact["conflict"] for fact in peer["fields"].values()),
        "peer_label_shared": peer["label_shared"]}
    return [reason for reason in UNCERTAINTY if found.get(reason)]


def _dependency(relation, device: str) -> dict | None:
    scope = DEPENDENCY_SCOPES.get(relation["relationship_type"])
    if scope is None:
        return None
    return {"scope": scope, "direction": ("device_depends_on_peer" if relation["source_device"] == device
                                          else "peer_depends_on_device")}


def _connection(store: Store, snapshot: TopologySnapshot, relation, device: str, peers: dict, now: datetime) -> dict:
    outgoing = relation["source_device"] == device
    sides = ("source", "target") if outgoing else ("target", "source")
    own, other = (_interface(store, store.require("interfaces", relation[side + "_interface"]), now)
                  if relation[side + "_interface"] else None for side in sides)
    evidence = _evidence(store, snapshot, relation, now)
    item = {"relationship_id": relation["id"], "relationship_type": relation["relationship_type"],
            "direction": "outgoing" if outgoing else "incoming", "dependency": _dependency(relation, device),
            "peer": peers[relation[sides[1] + "_device"]], "interface": own, "peer_interface": other,
            "basis": _basis(evidence), "evidence": evidence}
    return {**item, "uncertainty": _doubts(store, snapshot, relation, item, now)}


def _relations(store: Store, snapshot: TopologySnapshot, device: str) -> tuple[list, int]:
    """Load the device's supported links, dependents first, and count links that lost support."""
    supported, bindings = relation_condition(snapshot, device)
    incident = " FROM relations r WHERE (r.source_device=? OR r.target_device=?)"
    maximum = store.policy.limits.observations
    rows = store.connection.execute("SELECT r.*" + incident + " AND " + supported + " LIMIT ?",
                                    (device, device, *bindings, maximum + 1)).fetchall()
    if len(rows) > maximum:
        raise RequestError("device_id: this device has more recorded connections than limits.observations")
    # Each inspection records its own link. Compare endpoints, so that a link the
    # latest inspection still supports does not count as lost.
    keys = ",".join("r." + key for key in ENDPOINT_KEYS)
    withdrawn = store.connection.execute(
        f"SELECT COUNT(*) FROM (SELECT {keys}{incident} EXCEPT SELECT {keys}{incident} AND {supported})",
        (device, device, device, device, *bindings)).fetchone()[0]

    def order(row) -> tuple:
        dependency = _dependency(row, device)
        rank = 2 if dependency is None else int(dependency["direction"] == "device_depends_on_peer")
        return rank, row["relationship_type"], row["id"]
    return sorted(rows, key=order), withdrawn


def _summary(rows: list, device: str, withdrawn: int, interfaces: int) -> dict:
    """Count all current links, not only this page."""
    outgoing = sum(row["source_device"] == device for row in rows)
    result = {"connection_count": len(rows), "incoming_count": len(rows) - outgoing, "outgoing_count": outgoing,
              "withdrawn_connection_count": withdrawn, "interface_count": interfaces}
    for name, own, other in (("dependent_device_counts", "target_device", "source_device"),
                             ("depends_on_device_counts", "source_device", "target_device")):
        result[name] = {scope: len({row[other] for row in rows if row[own] == device
                                    and row["relationship_type"] == kind})
                        for kind, scope in DEPENDENCY_SCOPES.items()}
    return result


def _answer(store: Store, params: dict, now: datetime) -> dict:
    device, limit, offset = params["device_id"], params["limit"], params["offset"]
    selected = _device(store, device, now)
    snapshot = TopologySnapshot(store, now, device=device)
    rows, withdrawn = _relations(store, snapshot, device)
    page = rows[offset:offset + limit]
    peers = {peer: _device(store, peer, now) for peer in sorted(
        {row[key] for row in page for key in ("source_device", "target_device")} - {device})}
    _mark_shared_labels(store, [selected, *peers.values()], now)
    interfaces = store.connection.execute("SELECT * FROM interfaces WHERE device_id=? ORDER BY id LIMIT ? OFFSET ?",
                                          (device, limit, offset)).fetchall()
    total = store.connection.execute("SELECT COUNT(*) FROM interfaces WHERE device_id=?", (device,)).fetchone()[0]
    connections = [_connection(store, snapshot, row, device, peers, now) for row in page]
    reasons = {reason for item in connections for reason in item["uncertainty"]}
    kinds = {row["relationship_type"] for row in page}
    return {"view": "connections", "device": selected, "summary": _summary(rows, device, withdrawn, total),
            "interfaces": [_interface(store, row, now) for row in interfaces], "connections": connections,
            "meanings": {
                "relationship_type": {kind: text for kind, text in RELATIONSHIPS.items() if kind in kinds},
                "dependency_scope": {scope: DEPENDENCIES[scope] for kind, scope in DEPENDENCY_SCOPES.items()
                                     if kind in kinds},
                "uncertainty": {reason: text for reason, text in UNCERTAINTY.items() if reason in reasons}},
            "completeness": "Only recorded direct links are listed. A missing link or dependency is missing knowledge, "
                            "not proof that nothing is connected or depends on this device.",
            "history_query": {"view": "history", "device_id": device},
            "limit": limit, "offset": offset, "has_more": max(len(rows), total) > offset + limit,
            "discovery_performed": False,
            "reachability": "historical evidence only; current reachability not established"}


def query_connections(policy: Policy, params: dict, now: datetime) -> dict:
    """Read one existing device in one snapshot and deadline; never create a missing store."""
    deadline = time.monotonic() + policy.limits.operation_timeout_seconds
    if not policy.database.exists():
        raise RequestError("device_id: select an existing atlas entity")
    with Store(policy, deadline=deadline) as store, store.snapshot():
        result = _answer(store, params, now)
        store.check_deadline()
        return result
