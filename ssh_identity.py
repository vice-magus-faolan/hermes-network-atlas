# SPDX-License-Identifier: GPL-3.0-or-later
"""Current-policy SSH destination resolution. Knowledge and permission are separate."""
from __future__ import annotations

import re

from .config import NAME_PATTERN, Policy
from .errors import RequestError
from .storage import Store


class AliasBoundError(ValueError):
    """More alias records are stored than one lookup may read, so no target is proven unambiguous."""


def _alias_candidates(store: Store, alias: str, limit: int) -> list[str]:
    """Only this context's operator/qualified direct alias mappings anchor a device."""
    rows = store.connection.execute("""SELECT DISTINCT a.device_id FROM aliases a JOIN observations o
      ON o.id=a.observation_id WHERE a.policy_context=? AND a.alias=?
      AND (o.confidence='user_supplied' OR (o.confidence='observed' AND o.qualified=1))
      ORDER BY a.device_id LIMIT ?""", (str(store.policy.home), alias, limit)).fetchall()
    return [row[0] for row in rows]


def alias_candidates(store: Store, alias: str) -> list[str]:
    """Enumerate complete candidate identities or refuse an oversized result."""
    candidates = _alias_candidates(store, alias, store.policy.limits.result_count + 1)
    if len(candidates) > store.policy.limits.result_count:
        raise AliasBoundError("alias candidates exceed bound")
    return candidates


def alias_is_ambiguous(store: Store, alias: str) -> bool:
    """Two distinct candidates prove ambiguity regardless of response pagination."""
    return len(_alias_candidates(store, alias, 2)) > 1


def mapped_alias(store: Store, device: str) -> str:
    """Return the one authorized alias that names only this device, or refuse."""
    store.require("devices", device, field="target")
    rows = store.connection.execute(
        "SELECT alias FROM aliases WHERE device_id=? AND policy_context=? ORDER BY alias LIMIT ?",
                                    (device, str(store.policy.home), store.policy.limits.result_count + 1)).fetchall()
    if len(rows) > store.policy.limits.result_count:
        raise AliasBoundError("device alias count exceeds bound")
    eligible = [row[0] for row in rows if row[0] in store.policy.authorized_aliases
                and alias_candidates(store, row[0]) == [device]]
    if len(eligible) != 1:
        raise RequestError("target: device requires one unambiguous locally authorized SSH alias")
    return eligible[0]


def resolve_in_store(store: Store, target: str) -> str:
    """Resolve only configured aliases or exact stable device IDs, never hostnames/IPs."""
    if target in store.policy.authorized_aliases:
        if len(alias_candidates(store, target)) > 1:
            raise RequestError("target: alias association is ambiguous; repair the operator mapping")
        return target
    return mapped_alias(store, target)


def resolve_target(policy: Policy, params: object, deadline: float) -> str:
    """Exact schema validation precedes read-only mapping lookup and all transport."""
    if not isinstance(params, dict) or set(params) != {"target"}:
        raise RequestError("target: configured alias or device ID required, no other arguments")
    target = params["target"]
    if not isinstance(target, str) or re.fullmatch(NAME_PATTERN, target) is None:
        raise RequestError("target: stable configured SSH alias or device ID required")
    if len(target) > policy.limits.input_chars or not policy.authorized_aliases:
        raise RequestError("target: check input length and current ssh.enabled/hosts inspection authorization")
    if not policy.database.exists():
        if target not in policy.authorized_aliases:
            raise RequestError("target: select a locally authorized SSH alias or known device")
        return target
    with Store(policy, deadline=deadline) as store, store.snapshot():
        return resolve_in_store(store, target)
