# SPDX-License-Identifier: GPL-3.0-or-later
"""Per-field selection and evidence-qualified freshness, shared by query and map."""
from __future__ import annotations

from datetime import datetime, timedelta
import json
import sqlite3

from .errors import BoundsError
from .storage import Store, timestamp

OPERATOR_FIELDS = ("canonical_name", "description", "device_type", "retired")
DEVICE_FIELDS = (*OPERATOR_FIELDS, "hostname", "os", "manufacturer", "ssh_alias")
INTERFACE_FIELDS = ("name", "interface_type", "state", "mac_address")
RELATION_TYPES = ("physical", "virtual", "parent", "bridge_member", "routes_via", "hosted_on", "unknown")

# Everything recorded about one :device, its interfaces, addresses and relationships.
# Naming every stored subject kind lets the fact_lookup index serve it, not a full scan.
DEVICE_HISTORY = """(subject_kind IN ('device','interface','address','relationship','route','neighbor')
  AND entity_id IN (SELECT :device UNION ALL SELECT id FROM interfaces WHERE device_id=:device UNION ALL
    SELECT a.id FROM addresses a JOIN interfaces i ON i.id=a.interface_id WHERE i.device_id=:device UNION ALL
    SELECT id FROM relations WHERE source_device=:device OR target_device=:device))"""

# Shared bounded payloads; selection, ordering and row ceilings stay with callers.
ORIGINAL_EVIDENCE_COLUMNS = (
    "o.id,o.batch_id,o.probe_id,o.subject_kind,substr(o.subject_anchor,1,?) AS subject_anchor,"
    "o.entity_id,o.field,substr(o.value_json,1,?) AS value_json,o.source,o.confidence,o.observed_at,"
    "o.evidence_kind,substr(o.explanation,1,?) AS explanation,o.neighbor_state,o.qualified")


def checked_evidence(store: Store, row) -> dict:
    """Refuse oversized original payloads before decoding; never expose a prefix."""
    store.check_deadline()
    for key in ("subject_anchor", "value_json", "explanation"):
        if row[key] is not None and len(row[key].encode("utf-8")) > store.policy.limits.output_bytes:
            raise BoundsError("stored evidence exceeds configured byte bound")
    value = evidence(row)
    if row["subject_kind"] == "address" and not isinstance(value["value"], dict):
        raise ValueError("invalid stored address evidence")
    return value


def selection_cte(now: datetime, stale_days: int, *, subject: tuple[str, str] | None = None,
                  field: str | None = None) -> tuple[str, tuple[str, ...]]:
    """SQL selects latest assertions per source then keeps every top-tier disagreement.

    Same-time writes from one source follow append order. Ordering across sources
    is presentation only: multiple distinct top-tier values produce no winner.
    Unqualified observations remain evidence, not canonical direct facts.
    """
    cutoff = timestamp(now - timedelta(days=stale_days))
    current = timestamp(now)
    where, bindings = "", ()
    if subject is not None:
        where, bindings = " AND subject_kind=? AND entity_id=?", subject
    if field is not None:
        where += " AND field=?"
        bindings += (field,)
    sql = """WITH latest AS (
      SELECT *, ROW_NUMBER() OVER (
        PARTITION BY subject_kind,entity_id,field,source,confidence,qualified
        ORDER BY observed_at DESC,rowid DESC) AS seq
      FROM observations WHERE entity_id IS NOT NULL AND observed_at<=?""" + where + """
    ), ranked AS (
      SELECT *, CASE
        WHEN field IN ('canonical_name','description','device_type','retired')
          THEN CASE WHEN confidence='user_supplied' THEN 0 ELSE 9 END
        WHEN field IN ('relationship','ssh_alias')
          THEN CASE WHEN confidence='user_supplied' THEN 0
                    WHEN confidence='observed' AND qualified=1 THEN 1 ELSE 3 END
        WHEN confidence='observed' AND qualified=1 AND observed_at>=? THEN 0
        WHEN confidence='user_supplied' THEN 1
        WHEN confidence='observed' AND qualified=1 THEN 2
        WHEN confidence='inferred' THEN 3 ELSE 9 END AS tier
      FROM latest WHERE seq=1
    ), best AS (
      SELECT subject_kind,entity_id,field,MIN(tier) AS tier FROM ranked WHERE tier<9
      GROUP BY subject_kind,entity_id,field
    ), chosen AS (
      SELECT r.* FROM ranked r JOIN best b
       ON r.subject_kind=b.subject_kind AND r.entity_id=b.entity_id AND r.field=b.field AND r.tier=b.tier
    ), canonical AS (
      SELECT subject_kind,entity_id,field,
        CASE WHEN COUNT(DISTINCT value_json)=1 THEN MIN(value_json) ELSE NULL END AS value_json,
        COUNT(DISTINCT value_json)>1 AS conflict FROM chosen
      GROUP BY subject_kind,entity_id,field
    ) """
    return sql, (current, *bindings, cutoff)


def selected_facts(connection: sqlite3.Connection, kind: str, entity: str,
                   now: datetime, stale_days: int, maximum: int = 100, *, field: str | None = None) -> dict:
    """Expose canonical values, winning provenance, assertions, and explicit conflicts."""
    # Restrict indexed history before windowing, not just the final chosen rows.
    cte, params = selection_cte(now, stale_days, subject=(kind, entity), field=field)
    rows = connection.execute(cte + "SELECT * FROM chosen WHERE subject_kind=? AND entity_id=? "
                              "ORDER BY field,source,observed_at,id LIMIT ?",
                              (*params, kind, entity, maximum + 1)).fetchall()
    if len(rows) > maximum:
        raise BoundsError("canonical evidence exceeds configured result bound")
    fields = {}
    for row in rows:
        item = fields.setdefault(row["field"], {"value": None, "conflict": False, "evidence": []})
        item["evidence"].append(evidence(row))
    for item in fields.values():
        values = {json.dumps(entry["value"], sort_keys=True) for entry in item["evidence"]}
        item["conflict"] = len(values) > 1
        if not item["conflict"]:
            item["value"] = item["evidence"][0]["value"]
    return fields


def evidence(row: sqlite3.Row) -> dict:
    """Return bounded stored values with their actual provenance, not authority claims."""
    value = json.loads(row["value_json"])
    if row["evidence_kind"] == "configured_route":
        # Membership is immutable in storage, but a large host table must not
        # expand ordinary device/history output. Original IDs and full provenance
        # are retrieved through evidence_query pages and their relationship_id.
        value = {key: item for key, item in value.items()
                 if key not in {"route_evidence_ids", "supporting_evidence_ids"}}
    return {"id": row["id"], "field": row["field"], "value": value,
            "source": row["source"], "confidence": row["confidence"], "observed_at": row["observed_at"],
            "evidence_kind": row["evidence_kind"], "qualified": bool(row["qualified"]),
            "explanation": row["explanation"], "neighbor_state": row["neighbor_state"]}


def history_page(store: Store, params: dict) -> dict:
    """The complete view=history answer, also used to check a history link before it is offered."""
    store.require("devices", params["device_id"])
    rows = store.connection.execute(
        "SELECT * FROM observations WHERE " + DEVICE_HISTORY + " ORDER BY observed_at,id LIMIT :count OFFSET :offset",
        {"device": params["device_id"], "count": params["limit"] + 1, "offset": params["offset"]}).fetchall()
    return {"observations": [evidence(row) for row in rows[:params["limit"]]],
            "has_more": len(rows) > params["limit"], "limit": params["limit"], "offset": params["offset"]}


def freshness(row: sqlite3.Row, now: datetime, stale_days: int) -> str:
    """Age is read-only; no assertion or failed check manufactures a positive sighting."""
    if row["retired"]:
        return "retired"
    if row["last_seen"] is None:
        return "known"
    if row["last_seen"] < timestamp(now - timedelta(days=stale_days)):
        return "stale"
    return "observed"
