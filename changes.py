# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only comparison of stored knowledge at two instants; no collection or writes.

Evidence is placed by when it was observed, and counts only if its batch was
applied by the end of the window. Each source and evidence class is compared with
itself, so ageing or precedence alone is never a change. Missing evidence is not
a change either: reconciliation's own absence events are the only source of
not_observed entries, and only between two comparable eligible ping runs.
"""
from __future__ import annotations

from datetime import datetime
import json
import time

from .config import Policy
from .errors import RequestError
from .facts import evidence
from .storage import Store, response_json, timestamp

CATEGORIES = ("device_presence", "not_observed", "device_fact", "interface_fact", "address", "relationship")
SCOPE_KEYS = ("policy_context", "collector", "scope_name", "scope_value")

# A late application must not change an already reported window.
_ADMITTED = ("o.observed_at<=:until AND (o.batch_id IS NULL OR EXISTS "
             "(SELECT 1 FROM applications p WHERE p.batch_id=o.batch_id AND p.applied_at<=:until))")
_EVIDENCE = "o.id,o.rowid AS seq,o.observed_at,o.source,o.confidence,o.qualified"
# category: (projection and joins, unit column, device column). `fact` is the
# compared value. `member` separates elements of address/relationship sets, where
# a new element never supersedes the others.
_BRANCHES = {
    "device_fact": (
        "SELECT 'device_fact' AS category,o.entity_id AS device_id,o.entity_id AS unit_id,o.field AS field,"
        "'' AS member,o.value_json AS fact,NULL AS ended_at," + _EVIDENCE +
        # Unresolved originals have no entity; only their applied copies name a device.
        " FROM observations o WHERE o.subject_kind='device' AND o.entity_id IS NOT NULL",
        "o.entity_id", "o.entity_id"),
    "interface_fact": (
        "SELECT 'interface_fact' AS category,i.device_id AS device_id,i.id AS unit_id,o.field AS field,"
        "'' AS member,o.value_json AS fact,NULL AS ended_at," + _EVIDENCE +
        " FROM observations o JOIN interfaces i ON i.id=o.entity_id WHERE o.subject_kind='interface'",
        "i.id", "i.device_id"),
    "address": (
        "SELECT 'address' AS category,i.device_id AS device_id,i.id AS unit_id,o.field AS field,"
        "a.address||'/'||a.prefix_length AS member,a.address||'/'||a.prefix_length AS fact,a.ended_at AS ended_at,"
        + _EVIDENCE + " FROM observations o JOIN addresses a ON a.id=o.entity_id "
        "JOIN interfaces i ON i.id=a.interface_id WHERE o.subject_kind='address'", "a.interface_id", "i.device_id"),
    "relationship": (
        "SELECT 'relationship' AS category,r.source_device AS device_id,r.source_device AS unit_id,o.field AS field,"
        "json_array(r.relationship_type,r.target_device,r.source_interface,r.target_interface) AS member,"
        "json_array(r.relationship_type,r.target_device,r.source_interface,r.target_interface) AS fact,"
        "NULL AS ended_at," + _EVIDENCE +
        " FROM observations o JOIN relations r ON r.id=o.entity_id WHERE o.subject_kind='relationship'",
        "r.source_device", "r.source_device")}

COMPARISONS = {
    "comparable": "Complete applied runs of this exact scope exist before and inside the window.",
    "no_usable_baseline_run": "No complete applied run of this exact scope ended by the window start. "
                              "First evidence here is not proof of a change.",
    "no_usable_window_run": "Runs in the window were partial, failed, unapplied, without eligible coverage or "
                            "crossed its start. Missing evidence says nothing about absence.",
    "not_checked_in_window": "No run of this exact scope ended inside the window. No change listed does not mean "
                             "nothing changed.",
}


def _instant(value: object, key: str) -> str:
    try:
        if not isinstance(value, str):
            raise ValueError("timestamp text required")
        return timestamp(datetime.fromisoformat(value))
    except (ValueError, OverflowError) as exc:
        raise RequestError(f"{key}: RFC3339 timestamp with timezone required, such as 2026-01-02T00:00:00Z") from exc


def read_window(params: dict, now: datetime) -> dict[str, str]:
    """Resolve the half-open window (since, until]; the default end is the reader's clock."""
    current = timestamp(now)
    since = _instant(params.get("since"), "since")
    until = _instant(params["until"], "until") if "until" in params else current
    if until > current:
        raise RequestError("until: choose a time that is not in the future")
    if since >= until:
        raise RequestError("since: choose a time before the end of the window")
    return {"since": since, "until": until}


def _items(categories: tuple[str, ...], subject: str | None = None) -> str:
    """Admitted canonical evidence; a unit/device subject keeps detail reads indexed."""
    parts = []
    for category in categories:
        sql, unit, device = _BRANCHES[category]
        column = {"unit": unit, "device": device}.get(subject or "")
        parts.append(sql + " AND " + _ADMITTED + (f" AND {column}=:subject" if column else ""))
    return " UNION ALL ".join(parts)


def _states(items: str) -> str:
    """Latest evidence per source and class at each end, without ended assignments."""
    def at(instant: str) -> str:
        return ("SELECT * FROM (SELECT *,ROW_NUMBER() OVER (PARTITION BY category,unit_id,field,member,source,"
                f"confidence,qualified ORDER BY observed_at DESC,seq DESC) AS position FROM items "
                f"WHERE observed_at<=:{instant} AND (ended_at IS NULL OR ended_at>:{instant})) WHERE position=1")
    return f"WITH items AS ({items}), before AS ({at('since')}), after AS ({at('until')})"


def _require_bound(store: Store, count: int) -> None:
    if count > store.policy.limits.observations:
        raise RequestError("since/until: comparison exceeds limits.observations; choose a narrower window")


def _rows(store: Store, sql: str, bindings: dict) -> list:
    store.check_deadline()
    rows = store.connection.execute(
        sql + " LIMIT :bound", {**bindings, "bound": store.policy.limits.observations + 1}).fetchall()
    _require_bound(store, len(rows))
    return rows


def _changed(store: Store, window: dict) -> list[dict]:
    """Find changed units in SQL. A new device is one entry, not one per field."""
    # Another source holding a value never hides this source's first record or
    # ended assignment. One source repeating it in another class is no change.
    same = ("{0}.category=a.category AND {0}.unit_id=a.unit_id AND {0}.field=a.field "
            "AND {0}.source=a.source")
    sql = _states(_items(tuple(_BRANCHES))) + f""",
      known AS (SELECT device_id,MIN(observed_at) AS recorded,
        MIN(CASE WHEN confidence='observed' AND qualified=1 THEN observed_at END) AS observed
        FROM items GROUP BY device_id),
      held AS (SELECT DISTINCT category,unit_id,field,source,fact FROM before),
      units AS (
        SELECT a.category,a.device_id,a.unit_id,a.field FROM after a
          LEFT JOIN before b ON {same.format('b')} AND b.member=a.member
            AND b.confidence=a.confidence AND b.qualified=a.qualified
          LEFT JOIN held h ON {same.format('h')} AND h.fact=a.fact
          WHERE CASE WHEN b.id IS NULL THEN h.fact IS NULL ELSE b.fact<>a.fact END
        UNION
        SELECT b.category,b.device_id,b.unit_id,b.field FROM before b
          LEFT JOIN after a ON {same.format('b')} AND b.fact=a.fact
          WHERE b.ended_at<=:until AND a.id IS NULL)
      SELECT 'device_presence' AS category,device_id,device_id AS unit_id,
        CASE WHEN recorded<=:since THEN 'first_direct_observation'
             WHEN observed IS NULL THEN 'newly_recorded' ELSE 'newly_observed' END AS field
        FROM known WHERE recorded>:since OR observed>:since
      UNION ALL SELECT u.category,u.device_id,u.unit_id,u.field FROM units u
        JOIN known k ON k.device_id=u.device_id WHERE k.recorded<=:since"""
    return [dict(row) for row in _rows(store, sql, window)]


def _scopes(store: Store, window: dict) -> list[dict]:
    """Pair the latest usable run of each exact profile/collector/scope on both sides."""
    keys = ",".join(SCOPE_KEYS)
    rows = _rows(store, f"""WITH runs AS (
        SELECT b.*,b.rowid AS seq,p.applied_at,b.ended_at>:since AS recent,
          b.started_at<=:since AND b.ended_at>:since AS crossing,
          b.collector<>'ping' OR b.id IN (SELECT batch_id FROM probes WHERE absence_eligible=1) AS covered,
          COALESCE(json_array_length(p.result_json,'$.unresolved'),0) AS unresolved
        FROM batches b LEFT JOIN applications p ON p.batch_id=b.id AND p.applied_at<=:until
        WHERE b.collector IN ('local_passive','ping','ssh') AND b.ended_at<=:until),
      rated AS (SELECT *,completion='complete' AND applied_at IS NOT NULL AND covered AND NOT crossing AS usable
        FROM runs)
      SELECT * FROM (SELECT *,COUNT(*) OVER side AS run_count,
          SUM(completion<>'complete') OVER side AS incomplete_count,
          SUM(applied_at IS NULL) OVER side AS unapplied_count,SUM(crossing) OVER side AS crossing_count,
          SUM(unresolved) OVER side AS unresolved_count,
          SUM(NOT recent AND COALESCE(applied_at>:since,0)) OVER side AS late_applied_count,
          ROW_NUMBER() OVER (PARTITION BY {keys},recent ORDER BY usable DESC,ended_at DESC,seq DESC) AS position
        FROM rated WINDOW side AS (PARTITION BY {keys},recent))
      WHERE position=1 ORDER BY {keys},recent""", window)
    scopes = {}
    for row in rows:
        scope = scopes.setdefault(tuple(row[key] for key in SCOPE_KEYS), {
            **{key: row[key] for key in SCOPE_KEYS},
            "local_policy_context": row["policy_context"] == str(store.policy.home),
            "baseline": None, "window": None, "not_observed_without_baseline_sighting": 0})
        scope["window" if row["recent"] else "baseline"] = {
            "selected_run": {"batch_id": row["id"], **{key: row[key] for key in (
                "started_at", "ended_at", "completion", "applied_at")}},
            "usable": bool(row["usable"]),
            **{key: row[key] for key in ("run_count", "incomplete_count", "unapplied_count", "crossing_count",
                                         "unresolved_count", "late_applied_count")}}
    for scope in scopes.values():
        scope["comparison"] = _comparison(scope["baseline"], scope["window"])
        scope["explanation"] = COMPARISONS[scope["comparison"]]
    return list(scopes.values())


def _comparison(baseline: dict | None, current: dict | None) -> str:
    if current is None:
        return "not_checked_in_window"
    if not current["usable"]:
        return "no_usable_window_run"
    return "comparable" if baseline and baseline["usable"] else "no_usable_baseline_run"


def _not_observed(store: Store, window: dict, scopes: list[dict], listed: int) -> list[dict]:
    """Reuse reconciliation's saved absence decision for the latest comparable ping run.

    One change bound covers the already listed changes and every scope's absences.
    """
    entries = []
    for scope in scopes:
        if scope["collector"] != "ping" or scope["comparison"] != "comparable":
            continue
        run, baseline = (scope[side]["selected_run"]["batch_id"] for side in ("window", "baseline"))
        for event in _rows(store, "SELECT id,entity_id,details_json FROM audit_events WHERE batch_id=:run "
                           "AND action='not_observed' ORDER BY entity_id", {"run": run}):
            basis, sighting = _baseline_sighting(store, window, baseline, event["entity_id"])
            if sighting is None:
                scope["not_observed_without_baseline_sighting"] += 1
                continue
            entries.append({"category": "not_observed", "device_id": event["entity_id"], "unit_id": run,
                            "field": "not_observed_in_this_run", "scope": scope, "event": event,
                            "basis": basis, "sighting": sighting})
            _require_bound(store, listed + len(entries))
    return entries


def _baseline_sighting(store: Store, window: dict, baseline: str, device: str) -> tuple[str, dict | None]:
    """Require the device, or an unidentified reply at its proven address, in the baseline run."""
    bindings = {**window, "baseline": baseline, "subject": device}
    direct = store.connection.execute(
        "SELECT o.* FROM observations o JOIN addresses a ON a.id=o.entity_id JOIN interfaces i ON i.id=a.interface_id "
        "WHERE o.batch_id=:baseline AND o.subject_kind='address' AND o.qualified=1 AND i.device_id=:subject "
        "ORDER BY o.observed_at DESC,o.id LIMIT 1", bindings).fetchone()
    if direct is not None:
        return "device_identified", _shown(direct, window)
    # A reply without a MAC never identifies its sender. It is comparable only
    # because direct evidence had already placed this device at that address, and
    # that assignment was still open, when the reply was observed. Later evidence
    # or a later end says nothing about who held the address at that moment.
    reply = store.connection.execute(
        "SELECT r.* FROM observations r WHERE r.batch_id=:baseline AND r.entity_id IS NULL AND r.qualified=1 "
        "AND r.subject_kind='address' AND json_extract(r.subject_anchor,'$.kind')='unresolved' "
        "AND EXISTS (SELECT 1 FROM addresses a JOIN interfaces i ON i.id=a.interface_id "
        "JOIN observations o ON o.subject_kind='address' AND o.entity_id=a.id "
        "WHERE a.address=json_extract(r.value_json,'$.address') AND i.device_id=:subject AND o.qualified=1 "
        "AND o.observed_at<=r.observed_at AND (a.ended_at IS NULL OR a.ended_at>r.observed_at) AND " + _ADMITTED +
        ") ORDER BY r.observed_at DESC,r.id LIMIT 1", bindings).fetchone()
    return "address_reply_only", _shown(reply, window) if reply is not None else None


def _shown(row, window: dict) -> dict:
    return {**evidence(row), "batch_id": row["batch_id"], "evidence_in_window": row["observed_at"] > window["since"]}


def _edge(store: Store, window: dict, device: str, *, direct: bool, newest: bool) -> dict | None:
    """Return a device's oldest or newest admitted evidence, optionally direct only."""
    order = "DESC" if newest else "ASC"
    row = store.connection.execute(
        f"WITH items AS ({_items(('device_fact', 'interface_fact', 'address'), 'device')}) "
        "SELECT o.* FROM items s JOIN observations o ON o.id=s.id "
        "WHERE NOT :direct OR (s.confidence='observed' AND s.qualified=1) "
        f"ORDER BY s.observed_at {order},s.seq {order} LIMIT 1",
        {**window, "subject": device, "direct": direct}).fetchone()
    return _shown(row, window) if row is not None else None


def _side(store: Store, window: dict, category: str, subject: str, *, by: str = "unit") -> dict[str, list]:
    """Load one subject's evidence at both ends, newest first."""
    # Address and relationship values come from their typed rows, so receipt
    # details such as route counts are not shown as part of the compared value.
    sql = _states(_items((category,), by)) + """
      SELECT s.side,s.device_id,s.fact,s.ended_at,o.* FROM (SELECT 'before' AS side,* FROM before
        UNION ALL SELECT 'after' AS side,* FROM after) s JOIN observations o ON o.id=s.id
      ORDER BY s.observed_at DESC,s.id"""
    sides = {"before": [], "after": []}
    for row in _rows(store, sql, {**window, "subject": subject}):
        sides[row["side"]].append(row)
    return sides


def _present(store: Store, window: dict, category: str, row) -> dict:
    item = _shown(row, window)
    if category == "relationship":
        kind, target, source_interface, target_interface = json.loads(row["fact"])
        item.update(relationship_id=row["entity_id"], value={
            "relationship_type": kind, "target_device": target,
            "source_interface": source_interface, "target_interface": target_interface})
    if category == "address":
        item["assignment_id"] = row["entity_id"]
        item["also_recorded_on_device_ids"] = _other_devices(store, window, row)
        if row["ended_at"] is not None and row["ended_at"] <= window["until"]:
            event = store.connection.execute("SELECT id FROM audit_events WHERE entity_id=? AND action='address_ended'",
                                             (row["entity_id"],)).fetchone()
            item.update(ended_at=row["ended_at"], ended_event_id=event["id"] if event else None)
    return item


def _other_devices(store: Store, window: dict, row) -> list[str]:
    """Name every other device recorded at this address, including past assignments."""
    rows = _rows(store, "SELECT DISTINCT i.device_id FROM addresses a JOIN interfaces i ON i.id=a.interface_id "
                 "JOIN observations o ON o.subject_kind='address' AND o.entity_id=a.id "
                 "WHERE a.address=:address AND i.device_id<>:device AND " + _ADMITTED + " ORDER BY i.device_id",
                 {**window, "address": json.loads(row["value_json"])["address"], "device": row["device_id"]})
    return [other["device_id"] for other in rows]


def _change(records: dict[str, set], values: dict[str, set]) -> str:
    """Separate a further source for values already held from a different value or an end."""
    if not records["before"]:
        return "first_recorded"
    if records["before"] < records["after"] and values["before"] == values["after"]:
        return "first_recorded_by_source"
    return "changed"


def _unit(store: Store, window: dict, key: dict, limit: int) -> dict:
    """Show both ends of one changed unit, differing records first, with exact omissions."""
    sides = {side: [row for row in rows if row["field"] == key["field"]]
             for side, rows in _side(store, window, key["category"], key["unit_id"]).items()}
    values = {side: {row["fact"] for row in rows} for side, rows in sides.items()}
    records = {side: {(row["source"], row["fact"]) for row in rows} for side, rows in sides.items()}
    result = {"change": _change(records, values), "field": key["field"]}
    if key["category"] in {"interface_fact", "address"}:
        result["interface_id"] = key["unit_id"]
    if key["category"] in {"device_fact", "interface_fact"}:
        result["conflicting_values"] = len(values["after"]) > 1
    for side, other in (("before", "after"), ("after", "before")):
        rows = sorted(sides[side], key=lambda row, other=other: (row["source"], row["fact"]) in records[other])
        result[side] = [_present(store, window, key["category"], row) for row in rows[:limit]]
        result[side + "_omitted_count"] = max(0, len(rows) - limit)
    return result


def _presence(store: Store, window: dict, key: dict, scopes: list[dict], limit: int) -> dict:
    """Explain first evidence, naming an earlier comparable run only when one exists."""
    device, change = key["device_id"], key["field"]
    first = _edge(store, window, device, direct=change != "newly_recorded", newest=False)
    recorded = _edge(store, window, device, direct=False, newest=False)
    batch = first["batch_id"] if first else None
    origin = store.require("batches", batch) if batch else None
    baseline = next((scope["baseline"]["selected_run"]["batch_id"] for scope in scopes
                     if origin is not None and scope["baseline"] and scope["baseline"]["usable"]
                     and all(scope[name] == origin[name] for name in SCOPE_KEYS)), None)
    result = {"change": change, "before": [recorded] if change == "first_direct_observation" else [],
              "after": [first], "comparable_baseline_run_id": baseline}
    for name, category in (("addresses", "address"), ("relationships", "relationship")):
        rows = _side(store, window, category, device, by="device")["after"]
        result[name] = [_present(store, window, category, row) for row in rows[:limit]]
        result[name + "_omitted_count"] = max(0, len(rows) - limit)
    return result


def _absence(store: Store, window: dict, key: dict) -> dict:
    scope = key["scope"]
    return {"change": key["field"], "run": scope["window"]["selected_run"],
            "baseline_run": scope["baseline"]["selected_run"],
            **{name: scope[name] for name in (*SCOPE_KEYS, "local_policy_context")},
            "addresses": json.loads(key["event"]["details_json"])["addresses"], "event_id": key["event"]["id"],
            "baseline_basis": key["basis"], "before": [key["sighting"]], "after": [],
            "latest_direct_evidence": _edge(store, window, key["device_id"], direct=True, newest=True),
            "meaning": "Not observed in this run only; not proof of an outage, removal or deletion."}


def _entry(store: Store, window: dict, key: dict, scopes: list[dict], limit: int) -> dict:
    if key["category"] == "device_presence":
        detail = _presence(store, window, key, scopes, limit)
    elif key["category"] == "not_observed":
        detail = _absence(store, window, key)
    else:
        detail = _unit(store, window, key, limit)
    names = [_shown(row, window) for row in _side(store, window, "device_fact", key["device_id"])["after"]
             if row["field"] in {"canonical_name", "hostname"}]
    return {"category": key["category"], "device_id": key["device_id"], "device_names": names, **detail}


def _baseline(store: Store | None, window: dict) -> dict:
    earliest = None if store is None else store.connection.execute(
        "SELECT MIN(o.observed_at) FROM observations o WHERE o.entity_id IS NOT NULL AND " + _ADMITTED,
        window).fetchone()[0]
    available = earliest is not None and earliest <= window["since"]
    return {"status": "available" if available else "none", "as_of": window["since"],
            "earliest_evidence_at": earliest,
            "meaning": ("Latest applied evidence observed at or before since, per source." if available else
                        "No applied evidence was observed at or before since. "
                        "Entries are first evidence, not proof that the network changed.")}


def _evidence_version(store: Store, window: dict) -> str:
    """Identify everything stored for this window, without a write or a schema change.

    A commit can still land behind a fixed end: its times are taken before its
    write lock. These rows are append-only and an assignment ends once, so equal
    counts at the same end mean the same evidence, and any late commit adds one.
    """
    store.check_deadline()
    counts = store.connection.execute(
        "SELECT (SELECT COUNT(*) FROM observations o WHERE " + _ADMITTED + "),"
        "(SELECT COUNT(*) FROM batches WHERE ended_at<=:until),"
        "(SELECT COUNT(*) FROM applications WHERE applied_at<=:until),"
        "(SELECT COUNT(*) FROM addresses WHERE ended_at<=:until)", window).fetchone()
    return "-".join(str(count) for count in counts)


def _boundary(instant: str, given: str | None, maximum: int) -> str:
    """Write one window end within the text limit, never rounded.

    The stored form is fixed width and can be longer than what the caller sent.
    The caller's own text was accepted under the same limit and names the same
    instant. A defaulted end can only drop zeros, so a real fraction may not fit.
    """
    if len(instant) <= maximum:
        return instant
    return given or instant.removesuffix("Z").rstrip("0").rstrip(".") + "Z"


def _continuation(store: Store | None, params: dict, window: dict, version: str | None, more: bool) -> dict:
    """Offer only a next page that this policy accepts and that detects late commits."""
    following = params["offset"] + params["limit"]
    if store is None or not more:
        return {"next_query": None, "next_query_unavailable": None}
    if following > store.policy.limits.page_offset:
        return {"next_query": None, "next_query_unavailable": (
            "limits.page_offset: more entries exist, but the next page is beyond this limit; "
            "repeat from offset 0 with a larger limit or a narrower window")}
    # Repeating the resolved end keeps later pages on the same window.
    maximum = store.policy.limits.input_chars
    texts = {**{key: _boundary(instant, params.get(key), maximum) for key, instant in window.items()},
             "evidence_version": version}
    unfit = [key for key, text in texts.items() if len(text) > maximum]
    if unfit:
        shorter_end = (" An explicit whole-second until that fits also works, but changes the window."
                       if unfit == ["until"] else "")
        return {"next_query": None, "next_query_unavailable": (
            f"limits.input_chars: more entries exist, but the exact {' and '.join(unfit)} for the next page would "
            "exceed this limit; repeat from offset 0. To keep this window, copy its since and until and raise "
            "limits.input_chars to fit the exact until and evidence_version. A larger limit helps only if all "
            f"changes and coverage fit one page within limits.result_count.{shorter_end}")}
    return {"next_query": {"view": "changes", **texts, "limit": params["limit"], "offset": following},
            "next_query_unavailable": None}


def _report(store: Store | None, params: dict, window: dict) -> dict:
    limit, offset = params["limit"], params["offset"]
    version = _evidence_version(store, window) if store else None
    if params.get("evidence_version", version) != version:
        raise RequestError("evidence_version: stored evidence for this window changed since the first page; "
                           "discard earlier pages and repeat from offset 0 without evidence_version")
    scopes = _scopes(store, window) if store else []
    keys = _changed(store, window) if store else []
    if store:
        keys += _not_observed(store, window, scopes, len(keys))
    keys.sort(key=lambda key: (CATEGORIES.index(key["category"]), key["device_id"], key["unit_id"], key["field"]))
    more = max(len(keys), len(scopes)) > offset + limit
    return {"view": "changes", "window": window, "baseline": _baseline(store, window),
            "changes": [_entry(store, window, key, scopes, limit) for key in keys[offset:offset + limit]]
            if store else [],
            "total_count": len(keys),
            "change_counts": {name: sum(key["category"] == name for key in keys) for name in CATEGORIES},
            "coverage": scopes[offset:offset + limit], "coverage_total_count": len(scopes),
            "comparison_counts": {name: sum(scope["comparison"] == name for scope in scopes) for name in COMPARISONS},
            "limit": limit, "offset": offset, "has_more": more,
            **_continuation(store, params, window, version, more),
            "discovery_performed": False,
            "reachability": "historical evidence only; current reachability not established"}


def query_changes(policy: Policy, params: dict, now: datetime) -> dict:
    """Compare one window in one read snapshot and deadline; never create a missing store."""
    window = read_window(params, now)
    deadline = time.monotonic() + policy.limits.operation_timeout_seconds
    if not policy.database.exists():
        return _report(None, params, window)
    with Store(policy, deadline=deadline) as store, store.snapshot():
        result = _report(store, params, window)
        response_json(result, policy.limits.output_bytes)
        store.check_deadline()
        return result
