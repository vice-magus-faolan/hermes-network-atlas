# SPDX-License-Identifier: GPL-3.0-or-later
"""Named TCP/UDP checks -> immutable batch -> endpoint projection -> fresh readback.

No service/identity inference or outgoing application bytes. Persistence is the recovery
boundary; application uses the existing unique-per-batch transactional marker.
"""
from __future__ import annotations

from contextlib import nullcontext
from ipaddress import ip_network
import json
import re
import sqlite3
import time
from typing import TYPE_CHECKING

from .batches import Probe, _scope, _validate_probes, store_batch
from .config import ActiveScopeError, ConfigError, Limits, NAME_PATTERN, Network, Policy, validate_network
from .endpoint_selection import Methods, narrow, requested, saved, shown, with_ports
from .errors import RequestError, StoreError, UpgradeRequiredError
from .host_schedule import Scheduler
from .host_transport import excluded
from .storage import Store, encode, identifier, require_current_schema, response_json, timestamp, utc_now

if TYPE_CHECKING:
    from .endpoint_continuation import Reservation

STATES = ('open', 'closed', 'no_response', 'unavailable', 'not_started')
RECOVERY_ERRORS = {
    'observations': ('limits.observations: endpoint address/port grid exceeds configured record budget; '
                     'restore sufficient limits and resume this batch'),
    'policy': 'endpoint policy: check current network/port authorization and resume this batch',
    'store': 'endpoint store: check database availability and compatible schema; resume this batch',
    'upgrade': UpgradeRequiredError.diagnostic,
    'io': 'endpoint local I/O: check store access and available space; resume this batch',
    'state': 'endpoint state or bounds: check stored evidence and configured limits; resume this batch',
}
RESULTS = {
    ('success', 'tcp_connected_response'): ('open', True),
    ('success', 'tcp_refused_response'): ('closed', True),
    ('success', 'udp_empty_reply'): ('open', True),
    ('success', 'udp_kernel_rejected'): ('closed', True),
    ('timeout', 'effective_transport_deadline'): ('no_response', False),
    ('timeout', 'tcp_host_unreachable'): ('no_response', False),
    ('timeout', 'udp_host_unreachable'): ('no_response', False),
    ('timeout', 'udp_nonempty_reply_inconclusive'): ('no_response', False),
    ('output_limit', 'shared_receive_limit'): ('unavailable', False),
    ('not_started', 'effective_deadline_before_start'): ('not_started', False),
    ('not_started', 'operation_deadline_exceeded'): ('not_started', False),
    ('not_started', 'host_deadline_before_start'): ('not_started', False),
    ('not_started', 'receive_budget_before_start'): ('not_started', False),
    **{('unavailable', 'udp_receive_' + code): ('unavailable', False) for code in (
        'transport_permission_denied', 'transport_protocol_unsupported', 'transport_socket_failed')},
    **{('unavailable', code): ('unavailable', False) for code in (
        'destination_excluded', 'transport_permission_denied',
        'transport_protocol_unsupported', 'transport_socket_failed')},
}


ENDPOINT_COLLECTORS = ('tcp_endpoint', 'endpoint')
CHECK_ARGUMENTS = {'network', 'tcp_ports', 'udp_ports', 'group', 'plan_only'}


def collector(network: Network) -> str:
    """Keep immutable TCP-only batches and their provenance unchanged."""
    return 'endpoint' if network.endpoint_udp_ports else 'tcp_endpoint'


def protocol(probe_name: str) -> str:
    """Only validated grid names reach this projection helper."""
    return probe_name.split('_', 1)[0]


def attempted(outcome: str, diagnostic: str) -> bool:
    """A post-send receive failure still represents attempted transport work."""
    return (outcome in {'success', 'timeout', 'output_limit'}
            or diagnostic.startswith('udp_receive_'))


class EndpointObservationLimitError(RequestError):
    """The saved endpoint grid no longer fits the current observation budget."""


def _authorized_network(policy: Policy, name: str, methods: Methods | None = None) -> Network:
    """Endpoint grants are independent of ping, ICMP, legacy ports and SSH.

    methods reduce the returned network to those ports; None keeps every allowed port.
    """
    network = next((item for item in policy.networks if item.name == name), None)
    if network is None:
        raise RequestError('network: select a configured endpoint network')
    if not network.endpoint_methods:
        raise RequestError('network.endpoints: enabled and nonempty tcp_ports or udp_ports required')
    validate_network(network, active=True)
    return network if methods is None else narrow(network, methods)


def _within_budget(policy: Policy, network: Network) -> Network:
    """Refuse over-budget collection before planning or transport effects."""
    if ip_network(network.cidr).num_addresses * len(network.endpoint_methods) > policy.limits.observations:
        raise EndpointObservationLimitError(
            'limits.observations: endpoint address/port grid exceeds configured record budget; '
            'check the configured limit against the original grid before retrying; '
            'a new check can select fewer ports')
    return network


def network_policy(policy: Policy, name: str, methods: Methods | None = None) -> Network:
    """Charge only the ports in use, not every port that policy allows."""
    return _within_budget(policy, _authorized_network(policy, name, methods))


def plans(network: Network) -> dict[str, tuple[str, int]]:
    """Exact code-owned grid, including excluded/unstarted destinations as evidence."""
    return {f'{method}_{port}_{index}': (str(address), port)
            for index, address in enumerate(ip_network(network.cidr)) for method, port in network.endpoint_methods}


def validate_probes(policy: Policy, name: str, probes: tuple[Probe, ...], *,
                    selection: tuple[str, ...] | None = None,
                    methods: Methods | None = None) -> dict[str, tuple[str, int]]:
    """Reject missing/duplicate/forged evidence before storage or projection.

    methods are the original batch's ports; selection is a continuation's part of that grid.
    """
    network = _authorized_network(policy, name, methods)
    addresses = ip_network(network.cidr).num_addresses
    # Compare saved authorization before budget: expansion is not a request to
    # increase collection limits. Only matching, in-budget grids become plans.
    names = (set(selection) if selection is not None else {
        f'{method}_{port}_{index}' for index in range(addresses) for method, port in network.endpoint_methods})
    if len(probes) != len(names) or {probe.probe_name for probe in probes} != names:
        raise RequestError('network.endpoints.tcp_ports/udp_ports: '
                           'endpoint evidence grid must match current port policy')
    expected = plans(network_policy(policy, name, methods))
    if not names <= expected.keys():
        raise RequestError('network.endpoints.tcp_ports/udp_ports: saved selection is outside current port policy')
    for probe in probes:
        if ((probe.outcome, probe.diagnostic_code) not in RESULTS
                or probe.observations or probe.evidence_kind != protocol(probe.probe_name) + '_endpoint'
                or probe.diagnostic_code.startswith('udp_') and protocol(probe.probe_name) != 'udp'
                or probe.diagnostic_code.startswith('tcp_') and protocol(probe.probe_name) != 'tcp'):
            raise ValueError('invalid endpoint evidence')
    return expected


def _owned_batch(store: Store, batch_id: str):
    batch = store.require('batches', batch_id)
    if batch['collector'] not in ENDPOINT_COLLECTORS or batch['policy_context'] != str(store.policy.home):
        raise RequestError('batch_id: select endpoint evidence owned by this profile')
    return batch


def saved_methods(store: Store, batch: sqlite3.Row) -> Methods | None:
    """Ports bound to an original batch; a continuation uses its original batch's ports."""
    return saved(store, batch, _authorized_network(store.policy, batch['scope_name']))


def verify_scope(store: Store, batch: sqlite3.Row, methods: Methods | None) -> None:
    """Saved work needs its exact network and transports in current policy."""
    network = _authorized_network(store.policy, batch['scope_name'], methods)
    if batch['collector'] != collector(network):
        raise RequestError('endpoint policy: saved transport protocols must match current port policy')
    kind, scope, _ = _scope(store, batch['collector'], batch['scope_name'])
    if (batch['scope_kind'], batch['scope_value']) != (kind, scope):
        raise RequestError('network.cidr: saved endpoint scope must match current network policy')


def _project(store: Store, batch: sqlite3.Row, methods: Methods | None, selection: tuple[str, ...] | None) -> dict:
    """One transaction serializes double resumes and prevents partial projections."""
    # Historical identity must remain visible after a policy limit is lowered.
    # The immutable hard ceiling bounds reads; current limits still gate use.
    rows = store.connection.execute('SELECT * FROM probes WHERE batch_id=? ORDER BY probe_name LIMIT ?',
                                    (batch['id'], Limits().observations + 1)).fetchall()
    probes = tuple(Probe(row['probe_name'], row['outcome'], row['started_at'], row['ended_at'], row['coverage_kind'],
                         row['coverage_value'], row['evidence_kind'], row['diagnostic_code']) for row in rows)
    grid = validate_probes(store.policy, batch['scope_name'], probes, selection=selection, methods=methods)
    _validate_probes(store, batch['collector'], 'network', batch['scope_value'], batch['started_at'],
                     batch['ended_at'], batch['completion'], probes)
    previous = store.connection.execute(
        'SELECT result_json FROM applications WHERE batch_id=?', (batch['id'],)).fetchone()
    if previous is not None:
        return json.loads(previous[0])
    counts: dict[str, int] = dict.fromkeys(STATES, 0)
    for row in rows:
        address, port = grid[row['probe_name']]
        state, qualified = RESULTS[(row['outcome'], row['diagnostic_code'])]
        store.connection.execute('INSERT INTO endpoint_observations VALUES (?,?,?,?,?,?)',
                                 (row['id'], address, protocol(row['probe_name']), port, state, int(qualified)))
        counts[state] += 1
    at, application = timestamp(utc_now()), identifier()
    result = {'id': application, 'batch_id': batch['id'], 'applied': True, 'projected': True,
              'observation_count': len(rows), 'state_counts': counts, 'applied_at': at}
    response_json(result, store.policy.limits.output_bytes)
    store.connection.execute(
        'INSERT INTO applications VALUES (?,?,?,?,?)', (application, batch['id'], 1, at, encode(result)))
    store.audit(application, 'endpoints_projected', batch['collector'], at, batch=batch['id'],
                details={'observation_count': len(rows)})
    return result


def _receipt(batch: str | None = None) -> dict:
    return {'batch_id': batch, 'persisted': batch is not None, 'applied': False, 'projected': False,
            'queryable': False, 'stage': 'collection', 'collection_performed': False}


def longest_recovery_error(policy: Policy, *additional: str) -> str:
    """Reserve named-scope diagnostics as well as static post-persistence errors.

    Include granted scopes too: the same envelope must fit no-contact recovery
    after their grants are withdrawn. Names and diagnostics are validated ASCII.
    """
    return max((*RECOVERY_ERRORS.values(), *additional,
                *(str(ActiveScopeError(network.name)) for network in policy.networks)), key=len)


def collection_completion(probes: tuple[Probe, ...]) -> str:
    """Exclude ineligible destinations, not genuine failed or unstarted work."""
    eligible = [probe for probe in probes if probe.diagnostic_code != 'destination_excluded']
    successes = sum(probe.outcome == 'success' for probe in eligible)
    if not successes:
        return 'failed'
    return 'complete' if successes == len(eligible) else 'partial'


def check(policy: Policy, params: object) -> dict:
    """Collect once, or resume a genuine local batch without any network effects."""
    if isinstance(params, dict) and set(params) in ({'preview_batch_id'}, {'continue_batch_id'}):
        from .endpoint_continuation import continuation
        return continuation(policy, params)
    if not isinstance(params, dict) or set(params) != {'batch_id'} and not (
            'network' in params and set(params) <= CHECK_ARGUMENTS):
        raise RequestError('endpoint arguments: select a configured network, optionally with group OR '
                           'tcp_ports/udp_ports, or give exactly one saved batch ID alone; '
                           'a saved batch keeps its own ports')
    key = 'network' if 'network' in params else 'batch_id'
    value = params[key]
    if not isinstance(value, str) or re.fullmatch(NAME_PATTERN, value) is None:
        raise RequestError(f'{key}: stable configured network name or batch ID required')
    deadline = time.monotonic() + policy.limits.operation_timeout_seconds
    # Ensure even a post-commit failure receipt can be emitted before any effects.
    # A plan has no effects to recover from; its caller bounds the plan itself.
    if params.get('plan_only') is not True:
        response_json({**_receipt('0' * 36), 'stage': 'projection', 'completion': 'complete',
                       'error': longest_recovery_error(policy)},
                      policy.limits.output_bytes)
    if key == 'network':
        plan_only = params.get('plan_only', False)
        if type(plan_only) is not bool:
            raise RequestError('plan_only: boolean required')
        network = _within_budget(policy, requested(_authorized_network(policy, value), params))
        return _plan(network) if plan_only else _collect(policy, network, deadline)
    # Validate ID/ownership before claiming anything persisted. Never create
    # a missing store on the resume path or borrow another profile's grant.
    with Store(policy, deadline=deadline) as store:
        batch = _owned_batch(store, value)
        previous = store.connection.execute('SELECT 1 FROM applications WHERE batch_id=?', (value,)).fetchone()
        receipt = {**_receipt(value), 'completion': batch['completion'],
                   'applied': previous is not None, 'projected': previous is not None}
    return _finish(policy, receipt, deadline)


def _plan(network: Network) -> dict:
    """Show the exact grid a check would use, without store access, reservation or contact."""
    addresses = [str(address) for address in ip_network(network.cidr)]
    skipped = sum(excluded(network, address) for address in addresses)
    ports = len(network.endpoint_methods)
    return {'network': network.name, 'scope_value': network.cidr, 'selected_ports': shown(network),
            'eligible_count': (len(addresses) - skipped) * ports, 'excluded_count': skipped * ports,
            'observation_count': len(addresses) * ports, 'stage': 'plan',
            'collection_performed': False, 'persisted': False}


def _collect(policy: Policy, network: Network, deadline: float) -> dict:
    """Check exactly this network's ports and save them with the batch."""
    require_current_schema(policy, deadline=deadline)
    started = timestamp(utc_now())
    reserve = min(policy.limits.busy_timeout_ms / 1000, policy.limits.operation_timeout_seconds / 4)
    probes = Scheduler(network, policy, deadline - reserve, endpoints=True).run()
    completion = collection_completion(probes)
    with Store(policy, writable=True, deadline=deadline) as store:
        batch_id = store_batch(store, collector(network), network.name, started, timestamp(utc_now()),
                               completion, probes, deadline=deadline, endpoint_methods=network.endpoint_methods)
        if not isinstance(batch_id, str):
            raise ValueError('endpoint persistence did not return a batch ID')
    receipt = {**_receipt(batch_id), 'collection_performed': True, 'completion': completion}
    return _finish(policy, receipt, deadline)


def _finish(policy: Policy, receipt: dict, deadline: float, *, reservation: Reservation | None = None) -> dict:
    from .endpoint_continuation import saved_selection
    receipt['stage'] = 'projection'
    try:
        if reservation is not None and reservation.policy is not policy:
            raise RequestError('endpoint continuation: matching request-local policy required')
        context = nullcontext(reservation.store) if reservation is not None else Store(
            policy, writable=True, deadline=deadline)
        with context as store, store.transaction():
            batch = _owned_batch(store, receipt['batch_id'])
            methods, selection = saved_selection(store, batch, reservation)
            verify_scope(store, batch, methods)
            receipt['completion'] = batch['completion']
            result = _project(store, batch, methods, selection)
            completion = batch['completion']
            network = _authorized_network(policy, batch['scope_name'], methods)
        receipt.update(applied=True, projected=True, completion=completion)
        receipt['stage'] = 'readback'
        # New connection + snapshot after commit, with the SAME aggregate deadline.
        readback = query_endpoints(
            policy, {'batch_id': receipt['batch_id'], 'limit': 1, 'offset': 0}, deadline=deadline)
        if readback['total_count'] != result['observation_count']:
            raise ValueError('endpoint readback mismatch')
        receipt.update(queryable=True, stage='queryable', observation_count=result['observation_count'],
                       state_counts=result['state_counts'])
        response_json(receipt, policy.limits.output_bytes)
        return with_ports(receipt, network, policy.limits.output_bytes)
    except (OSError, ValueError, sqlite3.Error) as exc:
        # Do not erase a durable ID, claim rolled-back work applied, or retry a
        # probe just because projection/query/output failed after persistence.
        category = ('upgrade' if isinstance(exc, UpgradeRequiredError) else
                    'observations' if isinstance(exc, EndpointObservationLimitError) else
                    'policy' if isinstance(exc, (ConfigError, RequestError)) else
                    'store' if isinstance(exc, (sqlite3.Error, StoreError)) else
                    'io' if isinstance(exc, OSError) else 'state')
        receipt['error'] = str(exc) if isinstance(exc, ActiveScopeError) else RECOVERY_ERRORS[category]
        # Keep this recovery receipt small even when final result exceeded output.
        receipt.pop('state_counts', None)
        receipt.pop('observation_count', None)
        return receipt


def endpoint_counts(store: Store) -> dict:
    """Global knowledge counters; these never confer local collection authority."""
    batches = store.connection.execute(
        "SELECT COUNT(*) FROM batches WHERE collector IN ('tcp_endpoint','endpoint')").fetchone()[0]
    pending = store.connection.execute(
        "SELECT COUNT(*) FROM batches b WHERE collector IN ('tcp_endpoint','endpoint') "
        "AND NOT EXISTS (SELECT 1 FROM applications a WHERE a.batch_id=b.id)").fetchone()[0]
    if store.schema_version < 2:
        return {'endpoint_count': 0, 'endpoint_observation_count': 0, 'endpoint_evidence_batches': batches,
                'responding_endpoint_count': 0, 'unprojected_endpoint_batches': pending}
    row = store.connection.execute(
        'SELECT COUNT(*),COUNT(DISTINCT address || char(0) || protocol || char(0) || port),'
        'COUNT(DISTINCT CASE WHEN qualified=1 THEN address || char(0) || protocol || char(0) || port END) '
        'FROM endpoint_observations').fetchone()
    return {'endpoint_count': row[1], 'endpoint_observation_count': row[0], 'endpoint_evidence_batches': batches,
            'responding_endpoint_count': row[2], 'unprojected_endpoint_batches': pending}


def query_endpoints(policy: Policy, args: dict, *, deadline: float | None = None) -> dict:
    """Bounded historical evidence, independent of device identity and local grants."""
    limit, offset = args['limit'], args['offset']
    empty = {'endpoints': [], 'total_count': 0, 'has_more': False, 'limit': limit, 'offset': offset,
             'discovery_performed': False, 'identity': 'not_established', 'current_reachability': 'not_established'}
    if not policy.database.exists():
        return empty
    end = deadline if deadline is not None else time.monotonic() + policy.limits.operation_timeout_seconds
    with Store(policy, deadline=end) as store, store.snapshot():
        if store.schema_version < 2:
            return empty
        clauses, bindings = [], []
        for key, column in (('address', 'e.address'), ('batch_id', 'b.id')):
            if key in args:
                clauses.append(column + '=?')
                bindings.append(args[key])
        where = ' WHERE ' + ' AND '.join(clauses) if clauses else ''
        source = ' FROM endpoint_observations e JOIN probes p ON p.id=e.probe_id JOIN batches b ON b.id=p.batch_id'
        parent = 'NULL AS parent_batch_id'
        if store.schema_version >= 3:
            source += ' LEFT JOIN endpoint_continuations c ON c.child_batch_id=b.id'
            parent = 'c.parent_batch_id'
        total = store.connection.execute('SELECT COUNT(*)' + source + where, bindings).fetchone()[0]
        rows = store.connection.execute(
            'SELECT e.*,p.batch_id,p.probe_name,p.outcome,p.diagnostic_code,p.started_at,p.ended_at AS checked_at,'
            'b.collector,b.source,b.policy_context,b.scope_name,b.scope_value,b.completion,' + parent + source + where +
            ' ORDER BY p.ended_at,e.probe_id LIMIT ? OFFSET ?', (*bindings, limit + 1, offset)).fetchall()
        result = {**empty, 'endpoints': [{**dict(row), 'qualified': bool(row['qualified']),
                    'qualification': ('historical_' + row['protocol'] + '_response_only' if row['qualified']
                                      else 'unvalidated_udp_reply_only'
                                      if row['diagnostic_code'] == 'udp_nonempty_reply_inconclusive'
                                      else 'no_response_or_no_check'),
                    'probe_method': 'udp_empty_datagram_v1' if row['protocol'] == 'udp' else 'tcp_connect',
                    'coverage': ('attempted_address_port_only' if attempted(row['outcome'], row['diagnostic_code'])
                                 else 'not_checked'),
                    'historical': True, 'device_id': None} for row in rows[:limit]],
                  'total_count': total, 'has_more': len(rows) > limit}
        response_json(result, policy.limits.output_bytes)
        return result
