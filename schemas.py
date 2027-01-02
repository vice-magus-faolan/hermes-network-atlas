# SPDX-License-Identifier: GPL-3.0-or-later
"""Model-facing bounded schemas; authority/provenance are never parameters."""

UPDATE_FIELDS = (
    "canonical_name", "description", "device_type", "hostname", "os", "ssh_alias", "relationship", "retired")
TOOL_UPDATE_FIELDS = tuple(field for field in UPDATE_FIELDS if field != "retired")

QUERY_SCHEMA = {
    "name": "network_query",
    "description": ("Read stored device inventory (hostname, OS, interfaces, addresses and provenance), endpoints, "
                    "relations or history. Use view=topology for retained SSH routes/neighbors and unresolved "
                    "next-hop reasons. Use view=status for bounded currently authorized next actions when "
                    "inventory is empty; view=unresolved explains original evidence and identity lineage; "
                    "add evidence_id to ask which device one observation could belong to. "
                    "Use view=changes with since for what changed across the network in a time window; its "
                    "not_observed entries and coverage gaps never mean offline or deleted. "
                    "Use view=connections with device_id for what connects to one device, on which interfaces and "
                    "addresses, and what depends on it; if a name matches several devices, ask which one. "
                    "Use view=health for what needs attention in the inventory and why: stale records, conflicts, "
                    "unresolved identity, this profile's collection coverage and its unapplied latest runs; one run "
                    "can count in both of the last two. Follow an example's evidence_query, or for a conflict the one "
                    "in each supporting_records entry. A null evidence_query means that configured limits allow no "
                    "answer; the example still cites its record or run. "
                    "None of these findings means offline or permits an action. "
                    "After inspect/discover, reconcile the returned batch_id before querying device IDs. "
                    "Historical evidence establishes neither current reachability nor access. Never collects."),
    "parameters": {
        "type": "object", "additionalProperties": False,
        "properties": {
            "view": {"type": "string", "enum": ["devices", "status", "history", "unresolved", "endpoints", "topology",
                                                "changes", "connections", "health"]},
            "since": {"type": "string", "maxLength": 64, "description": (
                "Changes view only, required: RFC3339 window start with timezone, e.g. 2026-01-02T00:00:00Z. "
                "Evidence observed at or before it is the baseline.")},
            "until": {"type": "string", "maxLength": 64, "description": (
                "Changes view only: RFC3339 window end, default now. Follow next_query for later pages.")},
            "evidence_version": {"type": "string", "maxLength": 128, "description": (
                "Changes view only: copy unchanged from next_query. If refused, evidence for the window changed; "
                "discard earlier pages and repeat from offset 0 without it.")},
            "batch_id": {"type": "string", "maxLength": 64, "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$",
                         "description": ("Optional exact stored batch filter for unresolved/endpoints/topology views; "
                                         "foreign origin remains read-only knowledge.")},
            "evidence_id": {"type": "string", "maxLength": 64, "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$",
                            "description": (
                "Unresolved view only, without other filters: id of one listed observation. Returns candidate "
                "devices with support, contradictions, missing evidence and next actions. Candidates are "
                "inference, never an established link; leaving it unresolved is a valid answer. address_context "
                "samples stored assignments of the same address on other or unknown networks: background, not "
                "candidates and not every sighting.")},
            **{key: {"type": "string", "maxLength": 4096} for key in
               ("device_id", "name", "address", "device_type", "status", "access_method",
                "relationship", "related_to", "text")},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            "offset": {"type": "integer", "minimum": 0, "maximum": 10000},
            "summary": {"type": "boolean", "description": (
                "Unresolved view only: compact current uncertainty for one required batch_id, offset zero. "
                "Omit or use false for complete original-evidence pagination.")},
        },
        "required": [],
    },
}

UPDATE_SCHEMA = {
    "name": "network_update",
    "description": ("Persist an explained inference about an existing device. "
                    "Does not override operator-owned facts, retire devices, or grant permission."),
    "parameters": {
        "type": "object", "additionalProperties": False,
        "properties": {
            "device_id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$", "maxLength": 64},
            "field": {"type": "string", "enum": list(TOOL_UPDATE_FIELDS)},
            "value": {"oneOf": [
                {"type": "string", "minLength": 1, "maxLength": 4096},
                {"type": "object", "additionalProperties": False,
                 "properties": {key: {"type": "string", "maxLength": 64} for key in
                                ("target_device", "relationship_type", "source_interface", "target_interface")},
                 "required": ["target_device", "relationship_type"]},
            ]},
            "explanation": {"type": "string", "minLength": 1, "maxLength": 4096},
        },
        "required": ["device_id", "field", "value", "explanation"],
    },
}

MAP_SCHEMA = {
    "name": "network_map",
    "description": ("Render stored inventory and supported relationships after reconciliation; never collects. "
                    "Isolated devices mean no supported links, not disconnection. For empty inventory use "
                    "network_query view=status for guidance; no invented links or live reachability claims. "
                    "Optional export explicitly writes fixed profile-local files."),
    "parameters": {"type": "object", "additionalProperties": False,
                   "properties": {"format": {"type": "string", "enum": ["text", "markdown", "mermaid"]},
                                  "export": {"type": "boolean"}}, "required": []},
}

DISCOVER_SCHEMA = {
    "name": "network_discover",
    "description": ("Collect bounded LAN host/interface/address evidence only for a currently enabled configured "
                    "network/mode. Passive neighbors are cached, not reachability; IP-only responses cannot "
                    "establish device identity. Does not apply inventory: pass returned batch_id to "
                    "network_reconcile, then network_query/network_map. For hostname/OS inventory of an "
                    "authorized SSH alias use network_inspect instead."),
    "parameters": {"type": "object", "additionalProperties": False,
                   "properties": {"network": {"type": "string", "maxLength": 64},
                                  "mode": {"type": "string", "enum": ["passive", "ping"]}},
                   "required": ["network", "mode"]},
}

RECONCILE_SCHEMA = {
    "name": "network_reconcile",
    "description": ("Apply a stored currently authorized local LAN/SSH batch to canonical devices, interfaces "
                    "and addresses; use the exact batch_id returned by network_inspect/network_discover "
                    "(or omit for latest eligible unapplied). Query returned device IDs and render network_map "
                    "afterward. IP-only/conflicting identity remains unresolved; endpoint batches use their "
                    "own resume path, not reconciliation. Never collects. Exact retries are idempotent; "
                    "missing means not observed, never offline/deleted."),
    "parameters": {"type": "object", "additionalProperties": False,
                   "properties": {"batch_id": {"type": "string", "maxLength": 64}}, "required": []},
}

INSPECT_SCHEMA = {
    "name": "network_inspect",
    "description": ("Obtain Linux machine inventory (hostname, OS, owned interfaces and IPv4/IPv6 addresses) "
                    "from one currently authorized configured SSH alias, even with no existing device ID, "
                    "or a uniquely mapped device. Uses fixed read-only probes and stores an immutable attempt. "
                    "Does not apply inventory: pass returned batch_id to network_reconcile, then query its "
                    "device IDs and render network_map. Retains route/neighbor configuration for conservative "
                    "logical next-hop inference, not physical links or new access grants."),
    "parameters": {"type": "object", "additionalProperties": False,
                   "properties": {"target": {"type": "string", "minLength": 1, "maxLength": 64,
                                              "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"}},
                   "required": ["target"]},
}

ENDPOINT_SCHEMA = {
    "name": "network_check_endpoints",
    "description": ("Check explicitly configured TCP/UDP endpoints, persist, project and read back historical "
                    "evidence. Select network, no-contact resume batch_id, read-only preview_batch_id, OR "
                    "explicit continue_batch_id to make NEW checks of remaining unattempted protocol/port tuples. "
                    "With network, name only the ports the user asked about: tcp_ports and/or udp_ports, OR one "
                    "operator-defined group. A protocol you leave out is not checked. Without a selection the "
                    "operator's configured ports are checked. Policy must allow every port: network_query "
                    "view=status shows listed ports, defaults and groups in configured_scopes; "
                    "endpoint_choose_tcp_ports or endpoint_choose_udp_ports true means you may name other ports of "
                    "that protocol. plan_only shows the exact ports without contact. Saved batches keep their own "
                    "ports; continuing needs only the remaining ones to be allowed still. "
                    "UDP sends one empty unicast datagram; silence is unknown, not open/closed. "
                    "Read stored results via network_query view=endpoints. Responses do not create device "
                    "identity or machine inventory; use authorized network_inspect for that. "
                    "No service identity, greetings or SSH authority."),
    "parameters": {"type": "object", "additionalProperties": False,
                   "properties": {
                       **{key: {"type": "string", "maxLength": 64, "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"}
                          for key in ("network", "batch_id", "preview_batch_id", "continue_batch_id")},
                       **{key: {"type": "array", "minItems": 1, "maxItems": 32, "uniqueItems": True,
                                "items": {"type": "integer", "minimum": 1, "maximum": 65535},
                                "description": f"With network only: check just these allowed {name} ports."}
                          for key, name in (("tcp_ports", "TCP"), ("udp_ports", "UDP"))},
                       "group": {"type": "string", "maxLength": 64, "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$",
                                 "description": "With network only, instead of ports: one configured port group."},
                       "plan_only": {"type": "boolean", "description": (
                           "With network only: show the selected ports and number of checks. "
                           "No contact, nothing saved.")}},
                   "oneOf": [{"required": [key]} for key in
                             ("network", "batch_id", "preview_batch_id", "continue_batch_id")]},
}
