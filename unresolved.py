# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only original collector evidence with explicit application/identity lineage.

NULL entity IDs identify immutable originals, NOT unresolved identity. Copies
made by reconciliation and its saved receipt establish identity state. Later
lineage uses the same typed subject anchor AND origin context, never an IP match.
No collection, policy admission, reconciliation or schema migration happens here.
"""
from __future__ import annotations

from datetime import datetime, timedelta
import json
import time

from .config import Policy
from .errors import RequestError
from .facts import ORIGINAL_EVIDENCE_COLUMNS, checked_evidence
from .identification import identify
from .storage import Store, response_json, timestamp
from .uncertainty import Subjects, original_rows, summarize, validate_application
from .topology import TopologySnapshot, route_answer


# Answers that list candidates pass maximum=limits.result_count, so they refuse instead of
# hiding one. The batch summary only counts them, so its limits.observations ceiling applies.
def _bounded(store: Store, sql: str, bindings: tuple, maximum: int) -> list:
    rows = store.connection.execute(sql + " LIMIT ?", (*bindings, maximum + 1)).fetchall()
    if len(rows) > maximum:
        raise ValueError("identity lineage exceeds configured detail bound")
    return rows


def _application(store: Store, batch: str, cache: dict) -> dict | None:
    if batch in cache:
        return cache[batch]
    # Old receipts can exceed a reader's lowered byte limit. Refuse, not truncate
    # reasons or hide candidates. Bound before bringing the JSON into Python.
    maximum = store.policy.limits.output_bytes
    row = store.connection.execute(
        "SELECT id,batch_id,applied_at,rowid AS sequence,substr(result_json,1,?) AS result_json "
        "FROM applications WHERE batch_id=?", (maximum + 1, batch)).fetchone()
    if row is None:
        cache[batch] = None
        return None
    if len(row["result_json"].encode("utf-8")) > maximum:
        raise ValueError("stored application exceeds configured byte bound")
    result = json.loads(row["result_json"])
    validate_application(store, result, batch)
    reasons = {}
    for entry in result.get("unresolved", []):
        store.check_deadline()
        reasons.setdefault(entry["evidence_id"], []).append(entry)
    cache[batch] = {**dict(row), "result": result, "reasons": reasons}
    return cache[batch]


def _reason(application: dict | None, ids: set[str], maximum: int) -> tuple[str | None, list[str]]:
    if application is None:
        return None, []
    entries = [entry for evidence_id in ids for entry in application["reasons"].get(evidence_id, [])]
    reasons = sorted({entry["reason"] for entry in entries})
    candidates = sorted({candidate for entry in entries for candidate in entry.get("candidate_device_ids", [])})
    if len(candidates) > maximum:
        raise ValueError("identity candidates exceed configured detail bound")
    return "; ".join(reasons) or None, candidates


def _application_info(application: dict | None) -> dict | None:
    if application is None:
        return None
    return {key: application[key] for key in ("id", "batch_id", "applied_at")}


def _subject_match(row) -> tuple[str, tuple]:
    # Unresolved IDs are collector labels, not strong identity. Even if reused,
    # they cannot relate two different addresses/values. MAC/alias anchors can
    # relate a subject's different fields/addresses within the same context.
    return ("o.subject_kind=? AND o.subject_anchor=? AND "
            "(json_extract(o.subject_anchor,'$.kind')<>'unresolved' OR (o.field=? AND o.value_json=?))",
            (row["subject_kind"], row["subject_anchor"], row["field"], row["value_json"]))


def _copied_devices(store: Store, row, batch: str, maximum: int, *, exact: bool) -> list[str]:
    match, bindings = _subject_match(row)
    restriction = " AND o.field=? AND o.value_json=? AND o.probe_id=?" if exact else ""
    values = (*bindings, row["field"], row["value_json"], row["probe_id"]) if exact else bindings
    rows = _bounded(store,
        "SELECT DISTINCT CASE o.subject_kind WHEN 'device' THEN d.id WHEN 'interface' THEN i.device_id "
        "WHEN 'address' THEN ai.device_id END AS resolved_device FROM observations o "
        "LEFT JOIN devices d ON o.subject_kind='device' AND d.id=o.entity_id "
        "LEFT JOIN interfaces i ON o.subject_kind='interface' AND i.id=o.entity_id "
        "LEFT JOIN addresses a ON o.subject_kind='address' AND a.id=o.entity_id "
        "LEFT JOIN interfaces ai ON ai.id=a.interface_id WHERE " + match + restriction +
        " AND o.batch_id=? AND o.entity_id IS NOT NULL AND resolved_device IS NOT NULL ORDER BY resolved_device",
        (*values, batch), maximum)
    return [entry["resolved_device"] for entry in rows]


def _state(application: dict | None, reason: str | None, candidates: list, resolved: list) -> str:
    if application is None:
        return "never_reconciled"
    if len(resolved) > 1 or candidates:
        return "reconciled_conflicting"
    if resolved:
        return "resolved_in_batch"
    return "reconciled_unresolved" if reason else "applied_without_identity_result"


def _lineage(store: Store, row, batch, application: dict | None, applications: dict, maximum: int) -> dict | None:
    match, bindings = _subject_match(row)
    sequence = application["sequence"] if application else 0
    later = store.connection.execute(
        "SELECT b.id FROM observations o JOIN batches b ON b.id=o.batch_id "
        "JOIN applications a ON a.batch_id=b.id WHERE " + match +
        " AND b.policy_context=? AND b.id<>? AND o.entity_id IS NULL AND o.observed_at>=? "
        "AND a.rowid>? AND (? OR b.rowid>?) ORDER BY a.rowid DESC LIMIT 1",
        (*bindings, batch["policy_context"], batch["id"], row["observed_at"], sequence,
         application is not None, batch["sequence"])).fetchone()
    if later is None:
        return None
    latest = _application(store, later["id"], applications)
    if latest is None:
        raise ValueError("lineage application missing from snapshot")
    originals = _bounded(store, "SELECT o.id FROM observations o WHERE " + match +
                         " AND o.batch_id=? AND o.entity_id IS NULL ORDER BY o.id", (*bindings, later["id"]), maximum)
    reason, candidates = _reason(latest, {entry["id"] for entry in originals}, maximum)
    resolved = _copied_devices(store, row, later["id"], maximum, exact=False)
    state = _state(latest, reason, candidates, resolved)
    return {"id": latest["id"], "batch_id": latest["batch_id"], "applied_at": latest["applied_at"],
            "state": state, "identity_reason": reason,
            "candidate_device_ids": candidates, "resolved_device_ids": resolved}


def _identity(store: Store, row, batch, application: dict | None, applications: dict, maximum: int) -> dict:
    reason, candidates = _reason(application, {row["id"]}, maximum)
    resolved = _copied_devices(store, row, batch["id"], maximum, exact=True) if application else []
    state = _state(application, reason, candidates, resolved)
    lineage = _lineage(store, row, batch, application, applications, maximum)
    if lineage:
        state = {"resolved_in_batch": "subsequently_resolved", "reconciled_conflicting": "subsequently_conflicting",
                 "reconciled_unresolved": "subsequently_unresolved"}.get(
                     lineage["state"], "subsequent_identity_unknown")
    return {"identity_state": state, "identity_reason": reason, "candidate_device_ids": candidates,
            "resolved_device_ids": resolved, "application": _application_info(application), "lineage": lineage}


def _freshness(row, now: datetime, stale_days: int) -> str:
    if not row["qualified"] or row["confidence"] != "observed":
        return "unqualified"
    if row["observed_at"] > timestamp(now):
        return "future"
    return "stale" if row["observed_at"] < timestamp(now - timedelta(days=stale_days)) else "fresh"


def _responder(row) -> bool:
    """SSH inventory of an IP/interface is not an exact-address response."""
    qualified = row["qualified"] and row["confidence"] == "observed"
    response = (row["evidence_kind"] == "ping_response"
                or (row["evidence_kind"] == "ssh_response" and row["subject_kind"] == "device"))
    return bool(qualified and response)


def _batch_summary(store: Store, batch) -> dict:
    # Fixed enum summary covers legacy V1 complete/partial/failed and every
    # supported outcome, independently of lowered evidence-page ceilings.
    from .query import _probe_totals
    totals = _probe_totals(store, batch["id"])
    return {**{key: batch[key] for key in ("id", "collector", "source", "policy_context", "scope_kind", "scope_name",
                                          "scope_value", "started_at", "ended_at", "completion")},
            "local_policy_context": batch["policy_context"] == str(store.policy.home), "probe_summary": totals,
            "scope_absence_eligible": batch["completion"] == "complete" and totals["absence_eligible_count"] > 0}


def _address_candidates(store: Store, address: str | None, maximum: int) -> list[str]:
    if address is None:
        return []
    rows = _bounded(store, "SELECT DISTINCT i.device_id FROM addresses a JOIN interfaces i ON i.id=a.interface_id "
                    "WHERE a.address=? AND a.ended_at IS NULL ORDER BY i.device_id", (address,), maximum)
    return [row["device_id"] for row in rows]


def _detail(store: Store, row, now: datetime, batches: dict, applications: dict) -> dict:
    store.check_deadline()
    batch_id = row["batch_id"]
    if batch_id not in batches:
        batch = store.connection.execute("SELECT *,rowid AS sequence FROM batches WHERE id=?", (batch_id,)).fetchone()
        batches[batch_id] = {"record": batch, "summary": _batch_summary(store, batch)}
        _application(store, batch_id, applications)
    batch = batches[batch_id]["record"]
    value = checked_evidence(store, row)
    address = value["value"].get("address") if row["subject_kind"] == "address" else None
    maximum = store.policy.limits.result_count
    candidates = _address_candidates(store, address, maximum)
    probe = store.connection.execute("SELECT id,probe_name,outcome,diagnostic_code,coverage_kind,coverage_value,"
                                     "started_at,ended_at,absence_eligible FROM probes WHERE id=? AND batch_id=?",
                                     (row["probe_id"], batch_id)).fetchone()
    return {**value, "subject_kind": row["subject_kind"], "subject_anchor": json.loads(row["subject_anchor"]),
            "entity_id": None, "address": address, "batch": batches[batch_id]["summary"],
            "probe": dict(probe) if probe else None, "freshness": _freshness(row, now, store.policy.stale_after_days),
            "historical_responder_evidence": _responder(row),
            "current_address_candidate_device_ids": candidates, "address_ownership_conflict": len(candidates) > 1,
            **_identity(store, row, batch, applications[batch_id], applications, maximum)}


def _page(store: Store, params: dict, now: datetime) -> dict:
    clauses, bindings = ["o.entity_id IS NULL"], []
    if "batch_id" in params:
        store.require("batches", params["batch_id"])
        clauses.append("o.batch_id=?")
        bindings.append(params["batch_id"])
    if "evidence_id" in params:
        clauses.append("o.id=?")
        bindings.append(params["evidence_id"])
    if "address" in params:
        clauses.append("o.subject_kind='address' AND json_extract(o.value_json,'$.address')=?")
        bindings.append(params["address"])
    total = store.connection.execute("SELECT COUNT(*) FROM observations o JOIN batches b ON b.id=o.batch_id WHERE "
                                     + " AND ".join(clauses), bindings).fetchone()[0]
    rows = store.connection.execute(
        "SELECT " + ORIGINAL_EVIDENCE_COLUMNS + " FROM observations o JOIN batches b ON b.id=o.batch_id WHERE "
        + " AND ".join(clauses) +
        " ORDER BY o.observed_at DESC,o.id LIMIT ? OFFSET ?",
        (store.policy.limits.output_bytes + 1,) * 3 + (*bindings, params["limit"] + 1, params["offset"])).fetchall()
    batches, applications = {}, {}
    return {"view": "unresolved",
            "evidence": [_detail(store, row, now, batches, applications) for row in rows[:params["limit"]]],
            "limit": params["limit"], "offset": params["offset"], "has_more": len(rows) > params["limit"],
            "total_count": total, "omitted_count": total - min(len(rows), params["limit"]),
            "discovery_performed": False,
            "reachability": "historical evidence only; current reachability not established"}


def _identification(store: Store, params: dict, now: datetime) -> dict:
    """The ordinary evidence item, unchanged, beside an inference about whose it could be."""
    page = _page(store, params, now)
    if not page["evidence"]:
        raise RequestError("evidence_id: select the id of an original observation listed by this view")
    item = page["evidence"][0]
    if item["subject_kind"] in {"route", "neighbor"}:
        raise RequestError("evidence_id: SSH route/neighbor evidence identifies no device; use view=topology")
    return {**page, "identification": identify(store, item, now)}


def explains(store: Store, evidence_id: str, now: datetime) -> bool:
    """Whether an evidence_id query answers in this snapshot, by running it.

    It bounds candidates, their records, saved receipts and bytes. Repeating those rules
    elsewhere would let an advertised query refuse.
    """
    params = {"evidence_id": evidence_id, "limit": store.policy.limits.result_count, "offset": 0}
    try:
        response_json(_identification(store, params, now), store.policy.limits.output_bytes)
    except ValueError:
        store.check_deadline()
        return False
    return True


def _current_identity(store: Store, row, batch, application, applications: dict) -> tuple[str, dict | None]:
    maximum = store.policy.limits.observations
    identity = _identity(store, row, batch, application, applications, maximum)
    state = identity["identity_state"]
    current = identity["lineage"] or identity
    value = checked_evidence(store, row)["value"]
    candidates = _address_candidates(store, value["address"], maximum) if row["subject_kind"] == "address" else []
    if len(candidates) > 1:
        return "current_unresolved", {"evidence_id": row["id"], "reason": "address_ownership",
                                      "candidate_device_ids": candidates}
    if state in {"resolved_in_batch", "subsequently_resolved"}:
        return "resolved", None
    if state == "never_reconciled":
        return "unapplied", None
    if state in {"reconciled_unresolved", "reconciled_conflicting",
                 "subsequently_unresolved", "subsequently_conflicting"}:
        return "current_unresolved", {"evidence_id": row["id"],
                                      "reason": current["identity_reason"] or "multiple_resolved_devices",
                                      "candidate_device_ids": current["candidate_device_ids"]}
    return "unknown", None


def _current_topology(snapshot: TopologySnapshot, row, application: dict | None) -> tuple[str, dict | None]:
    if row["subject_kind"] == "neighbor":
        return "supporting", None
    resolution = route_answer(snapshot, row)
    reason = resolution["reason"]
    if reason in {"supported", "no_next_hop"}:
        return "resolved", None
    if reason in {"stale_or_future_route", "superseded_inspection"}:
        return "inactive", None
    # The resolver shares one diagnostic for absent application and ambiguous origin.
    if reason == "unapplied_or_ambiguous_origin" and application is None:
        return "unapplied", None
    return "current_unresolved", {"evidence_id": row["id"], **resolution}


def _summary(store: Store, params: dict, now: datetime) -> dict:
    """Explicit one-batch projection, never a store-wide materialization."""
    store.require("batches", params["batch_id"])
    batch = store.connection.execute("SELECT *,rowid AS sequence FROM batches WHERE id=?",
                                     (params["batch_id"],)).fetchone()
    rows = original_rows(store, batch["id"])
    applications = {}
    application = _application(store, batch["id"], applications)
    subjects = Subjects(rows)
    topology = TopologySnapshot(store, now)
    counts: dict[str, int] = dict.fromkeys(
        ("current_unresolved", "resolved", "supporting", "unapplied", "unknown", "inactive"), 0)
    entries = []
    for row in rows:
        store.check_deadline()
        value = checked_evidence(store, row)["value"]
        if "address" in params and (row["subject_kind"] != "address" or value.get("address") != params["address"]):
            continue
        state, entry = (_current_topology(topology, row, application) if row["subject_kind"] in {"route", "neighbor"}
                        else _current_identity(store, row, batch, application, applications))
        counts[state] += 1
        if entry:
            entries.append(entry)
    total = sum(counts.values())
    return {"view": "unresolved", "evidence": [], "limit": params["limit"], "offset": 0, "has_more": False,
            "total_count": total, "omitted_count": total, "discovery_performed": False,
            "batch": _batch_summary(store, batch),
            "summary": {**{key + "_observation_count": value for key, value in counts.items()},
                        "uncertainty": summarize(entries, subjects, min(5, params["limit"]), "current")},
            "detail_query": {key: value for key, value in params.items() if key != "summary"},
            "reachability": "historical evidence only; current reachability not established"}


def query_evidence(policy: Policy, params: dict, now: datetime) -> dict:
    """Bound SQL and Python work by one policy deadline; never create a missing store."""
    deadline = time.monotonic() + policy.limits.operation_timeout_seconds
    if not policy.database.exists():
        if "batch_id" in params:
            raise RequestError("batch_id: select an existing atlas entity")
        if "evidence_id" in params:
            raise RequestError("evidence_id: select the id of an original observation listed by this view")
        result = {"view": "unresolved", "evidence": [], "limit": params["limit"], "offset": params["offset"],
                  "total_count": 0, "omitted_count": 0,
                  "has_more": False, "discovery_performed": False,
                  "reachability": "historical evidence only; current reachability not established"}
        response_json(result, policy.limits.output_bytes)
        return result
    with Store(policy, deadline=deadline) as store, store.snapshot():
        read = _identification if "evidence_id" in params else _summary if params.get("summary") else _page
        result = read(store, params, now)
        response_json(result, policy.limits.output_bytes)
        store.check_deadline()
        return result
