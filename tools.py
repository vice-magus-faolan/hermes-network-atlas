# SPDX-License-Identifier: GPL-3.0-or-later
"""Native handlers: explicit bounded discovery, stored knowledge and inference writes."""
from __future__ import annotations

from dataclasses import asdict
from collections.abc import Callable
import json
import shutil
import sqlite3

from .config import Policy
from .errors import RequestError, error_message
from .updates import Update, inference_update
from .core import apply_update
from .query import query
from .render import export_map, render_map
from .storage import Store, response_json
from .discovery import collect
from .reconcile import reconcile
from .inspection import collect as inspect_host
from .endpoint_selection import from_words
from .endpoints import check as check_endpoints

COMMAND_USAGE = ("status|show <id>|map [text|markdown|mermaid]|discover <network> <passive|ping>|"
                 "inspect <alias-or-id>|reconcile [batch-id]|"
                 "check-endpoints <network> [--tcp-ports <22,2222>] [--udp-ports <21027>] [--group <name>] "
                 "[--plan-only]|"
                 "resume-endpoints <batch-id>|preview-endpoints <batch-id>|continue-endpoints <batch-id>|help")


def update_receipt(update: Update) -> str:
    """Make validation visibly distinct from an applied/audited database update."""
    return json.dumps({"validated": True, "applied": False, "persisted": False,
                       "stage": "validation_only", "update": asdict(update)}, sort_keys=True)


def status(policy: Policy) -> str:
    """Summarize stored knowledge separately from profile-local authorization."""
    return response_json({**query(policy, {"view": "status"}), "stage": "v1", "persistence_available": True,
                          "availability": _availability(),
                          "configured_networks": [network.name for network in policy.networks],
                          "configured_scopes": [asdict(network) for network in policy.networks],
                          "authorized_for_atlas_ssh_inspection": list(policy.authorized_aliases),
                          "operator_update_route": "hermes network-atlas update"},
                         policy.limits.output_bytes)


def _availability() -> dict:
    """Check PATH only; neither executable presence nor native sockets prove access.

    Legacy ping uses Nmap; opt-in ICMP/custom TCP and endpoint methods use native
    sockets instead. Do not execute helpers or open sockets on this read path.
    """
    present = {name: shutil.which(name) is not None for name in ("ip", "nmap", "ssh")}
    return {"executable_presence": present,
            "methods": {"passive": "unverified" if present["ip"] else "missing_executable",
                        "legacy_ping": "unverified" if present["nmap"] else "missing_executable",
                        "socket_ping": "unverified", "tcp_endpoints": "unverified", "udp_endpoints": "unverified",
                        "ssh_inspection": "unverified" if present["ssh"] else "missing_executable"},
            "runtime": "unverified"}


class Handlers:
    """Resolve one validated native policy snapshot for each invocation."""

    def __init__(self, policy_loader: Callable[[], Policy]):
        self.policy_loader = policy_loader

    def query(self, params: object, **runtime_context: object) -> str:
        """Read existing state only; runtime kwargs never attest origin or supply policy."""
        del runtime_context
        try:
            policy = self.policy_loader()
            return (status(policy) if params == {"view": "status"}
                    else response_json(query(policy, params), policy.limits.output_bytes))
        except (OSError, ValueError, sqlite3.Error) as exc:
            return json.dumps({"error": error_message(exc), "applied": False})

    def update(self, params: object, **runtime_context: object) -> str:
        """Persist inference only, ignoring origin-like kwargs from runtime dispatch."""
        del runtime_context
        try:
            policy = self.policy_loader()
            update = inference_update(params, policy)
            if not policy.database.exists():
                raise RequestError("device_id: select an existing atlas device")
            with Store(policy, writable=True) as store:
                # apply_update checks this exact serialized receipt before commit.
                return response_json(apply_update(store, update), policy.limits.output_bytes)
        except (OSError, ValueError, sqlite3.Error) as exc:
            return json.dumps({"error": error_message(exc), "applied": False})

    def map(self, params: object, **runtime_context: object) -> str:
        """Render stored topology; output and fixed export paths are code-owned."""
        del runtime_context
        try:
            if not isinstance(params, dict) or not set(params) <= {"format", "export"}:
                raise RequestError("map arguments: only format and export are supported")
            format_name = params.get("format", "text")
            if not isinstance(format_name, str) or format_name not in {"text", "markdown", "mermaid"}:
                raise RequestError("format: choose text, markdown or mermaid")
            if type(params.get("export", False)) is not bool:
                raise RequestError("export: boolean required")
            policy = self.policy_loader()
            outputs = render_map(policy)
            files = ([str(policy.exports / name) for name in ("network_map.md", "network_map.mmd")]
                     if params.get("export", False) else [])
            result = response_json({"format": format_name, "content": outputs[format_name], "exports": files,
                                    "discovery_performed": False}, policy.limits.output_bytes)
            if params.get("export", False):
                export_map(policy, outputs)
            return result
        except (OSError, ValueError, sqlite3.Error) as exc:
            return json.dumps({"error": error_message(exc), "applied": False})

    def discover(self, params: object, **runtime_context: object) -> str:
        """Collect only an explicitly named current-policy network/mode; ignore kwargs."""
        del runtime_context
        try:
            policy = self.policy_loader()
            return response_json(collect(policy, params), policy.limits.output_bytes)
        except (OSError, ValueError, sqlite3.Error) as exc:
            return json.dumps({"error": error_message(exc), "applied": False, "persisted": False})

    def reconcile(self, params: object, **runtime_context: object) -> str:
        """Apply stored evidence only; no probe runs on this path."""
        del runtime_context
        try:
            policy = self.policy_loader()
            return response_json(reconcile(policy, params), policy.limits.output_bytes)
        except (OSError, ValueError, sqlite3.Error) as exc:
            return json.dumps({"error": error_message(exc), "applied": False})

    def check_endpoints(self, params: object, **runtime_context: object) -> str:
        """Primary durable endpoint operation; post-persistence failures retain ID/stages."""
        del runtime_context
        try:
            policy = self.policy_loader()
            return response_json(check_endpoints(policy, params), policy.limits.output_bytes)
        except (OSError, ValueError, sqlite3.Error) as exc:
            return json.dumps({"error": error_message(exc),
                               "persisted": False, "applied": False, "projected": False, "queryable": False})

    def inspect(self, params: object, **runtime_context: object) -> str:
        """Fixed probes only; runtime kwargs cannot supply target policy or commands."""
        del runtime_context
        try:
            policy = self.policy_loader()
            return response_json(inspect_host(policy, params), policy.limits.output_bytes)
        except (OSError, ValueError, sqlite3.Error) as exc:
            return json.dumps({"error": error_message(exc),
                               "applied": False, "persisted": False})

    def command(self, raw_args: str) -> str:
        """Slash origin is not attested by this runtime; refuse all operator writes."""
        if raw_args.strip() == "help":
            return json.dumps({"usage": COMMAND_USAGE, "operator_update_route": "hermes network-atlas update"})
        if raw_args.strip() == "status":
            return self.query({"view": "status"})
        parts = raw_args.split()
        if len(parts) == 2 and parts[0] == "show":
            return self.query({"device_id": parts[1]})
        if parts and parts[0] == "map" and len(parts) <= 2:
            return self.map({"format": parts[1] if len(parts) == 2 else "text"})
        collected = self._collection_command(parts)
        if collected is not None:
            return collected
        error = ("slash update origin cannot be attested; use the local operator CLI"
                 if parts and parts[0] == "update" else "invalid network command")
        return json.dumps({"error": error, "usage": COMMAND_USAGE, "applied": False})

    def _collection_command(self, parts: list[str]) -> str | None:
        """Exact slash collection arities route through the same validated handlers."""
        endpoint_keys = {"check-endpoints": "network", "resume-endpoints": "batch_id",
                         "preview-endpoints": "preview_batch_id", "continue-endpoints": "continue_batch_id"}
        if len(parts) == 2 and parts[0] in endpoint_keys:
            return self.check_endpoints({endpoint_keys[parts[0]]: parts[1]})
        if len(parts) > 2 and parts[0] == "check-endpoints":
            return self._selected_check(parts[1], parts[2:])
        if len(parts) == 2 and parts[0] == "inspect":
            return self.inspect({"target": parts[1]})
        if len(parts) == 3 and parts[0] == "discover":
            return self.discover({"network": parts[1], "mode": parts[2]})
        if parts and parts[0] == "reconcile" and len(parts) <= 2:
            return self.reconcile({"batch_id": parts[1]} if len(parts) == 2 else {})
        return None

    def _selected_check(self, network: str, words: list[str]) -> str | None:
        """Refuse a malformed selection rather than check the defaults instead."""
        try:
            selection = from_words(words)
        except RequestError as exc:
            return json.dumps({"error": error_message(exc), "persisted": False, "applied": False})
        return None if selection is None else self.check_endpoints({"network": network, **selection})
