# SPDX-License-Identifier: GPL-3.0-or-later
"""Checking only the allowed ports someone asked about, and keeping saved work bound to them."""
import argparse
from contextlib import redirect_stdout
import copy
import importlib
import io
import json
from pathlib import Path
import socket
import sqlite3
import unittest
from unittest.mock import patch

from helpers import load_package, scratch_home
from synthetic_sockets import SyntheticSockets

load_package()
commands, config, endpoints, schedule, transport, capability, storage, continuation, tools = (
    importlib.import_module('atlas_test_plugin.' + name) for name in
    ('commands', 'config', 'endpoints', 'host_schedule', 'host_transport', 'host_discovery',
     'storage', 'endpoint_continuation', 'tools'))

SSH = {('tcp', 22), ('tcp', 2222)}
RECOVERY_KEYS = ('batch_id', 'preview_batch_id', 'continue_batch_id')


class EndpointSelectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = scratch_home()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.raw: dict = {'networks': {'lab': {'cidr': '192.168.1.0/24', 'endpoints': {
            'enabled': True, 'tcp_ports': [22, 445, 2222, 8006], 'udp_ports': [21027],
            'defaults': {'tcp_ports': [22, 8006]},
            'groups': {'ssh': {'tcp_ports': [2222, 22]}, 'smb': {'tcp_ports': [445]},
                       'sync': {'tcp_ports': [8006], 'udp_ports': [21027]}}}}}}
        self.grant = self.raw['networks']['lab']['endpoints']

    def policy(self, raw=None, home=None):
        return config.validate_policy(raw or self.raw, home or self.home)

    def handlers(self, policy=None):
        return tools.Handlers(lambda: policy or self.policy())

    def cli(self, argv):
        parser = argparse.ArgumentParser(allow_abbrev=False)
        commands.setup_parser(parser)
        output = io.StringIO()
        with redirect_stdout(output):
            code = commands.run_command(parser.parse_args(argv), self.policy)
        result = json.loads(output.getvalue())
        self.assertEqual(code, 2 if 'error' in result else 0)
        return result

    def run_with(self, call, fixture=None):
        """Run one route over synthetic sockets; return its answer and the exact contacts."""
        fixture = fixture or SyntheticSockets()
        with fixture.install(schedule, transport, capability), patch.object(endpoints, 'time', fixture.clock), \
                patch.object(continuation, 'time', fixture.clock), patch.object(storage, 'time', fixture.clock):
            result = call()
        result = json.loads(result) if isinstance(result, str) else result
        self.assertTrue(all(sock.closed for sock in fixture.sockets))
        self.assertLessEqual(fixture.peak, 4)
        contacts = [(address, 'udp' if kind == socket.IPPROTO_UDP else 'tcp', port)
                    for _, address, kind, port in fixture.protocol_calls]
        self.assertEqual(len(contacts), len(set(contacts)))
        return result, set(contacts)

    def check(self, params, fixture=None, policy=None):
        return self.run_with(lambda: self.handlers(policy).check_endpoints(params), fixture)

    def changed(self, network=None, **settings):
        """Today's policy after an edit, with enough time to finish whatever remains."""
        raw = copy.deepcopy({**self.raw, 'limits': {}})
        raw['networks']['lab'].update(network or {})
        raw['networks']['lab']['endpoints'].update(settings)
        return self.policy(raw)

    def without_contact(self, params, policy=None):
        with patch.object(transport.socket, 'socket', side_effect=AssertionError('unexpected contact')):
            return json.loads(self.handlers(policy).check_endpoints(params))

    def history(self):
        with storage.Store(self.policy()) as store:
            return tuple(store.connection.iterdump())

    def event(self, batch):
        with storage.Store(self.policy()) as store:
            row, = store.connection.execute(
                "SELECT details_json FROM audit_events WHERE batch_id=? AND action='batch_stored'", (batch,))
            return json.loads(row[0])

    def partial(self, params):
        """A check whose deadline leaves work unstarted."""
        self.raw['limits'] = {'operation_timeout_seconds': 2, 'host_timeout_seconds': 1}
        result, contacts = self.check(params, SyntheticSockets(
            lambda address, port: 'closed' if address == '192.168.1.1' else 'filtered',
            udp_response=lambda address, port: 'filtered'))
        self.assertTrue(result['queryable'], result)
        self.assertGreater(result['state_counts']['not_started'], 0)
        return result, contacts

    def unfinished(self, params, pending):
        """A check that finished every port except one, which it never started."""
        begin = transport.begin_endpoint

        def started(network, address, port, deadline, *, protocol='tcp'):
            if (protocol, port) == pending:
                return None, ('not_started', 'effective_deadline_before_start', False)
            return begin(network, address, port, deadline, protocol=protocol)
        with patch.object(transport, 'begin_endpoint', started):
            result, contacts = self.check(params)
        self.assertTrue(result['queryable'], result)
        self.assertEqual(result['state_counts']['not_started'], 254)
        self.assertNotIn(pending, {(protocol, port) for _, protocol, port in contacts})
        return result['batch_id'], contacts

    def assert_finishes_exactly(self, batch, contacts, ports, policy):
        """Recover, preview and finish under this policy: its own ports, each pair once."""
        before = self.history()
        for key in ('batch_id', 'preview_batch_id'):
            saved = self.without_contact({key: batch}, policy)
            self.assertNotIn('error', saved)
            self.assertEqual(saved['selected_ports'], ports)
        self.assertEqual(self.history(), before)
        result, new = self.check({'continue_batch_id': batch}, policy=policy)
        self.assertTrue(result.get('queryable') and result['collection_performed'], result)
        self.assertEqual(result['selected_ports'], ports)
        expected = {(f'192.168.1.{i}', protocol, port) for i in range(1, 255)
                    for protocol in ('tcp', 'udp') for port in ports[protocol]}
        self.assertEqual(new, expected - contacts)
        final = self.without_contact({'preview_batch_id': result['batch_id']}, policy)
        self.assertEqual((final['state'], final['progress']['attempted']), ('exhausted', len(expected)))

    def test_unrelated_port_changes_never_invalidate_a_saved_check(self):
        ssh, mixed = {'tcp': [22, 2222], 'udp': []}, {'tcp': [22], 'udp': [21027]}
        only_ssh = {'tcp_ports': [22, 2222], 'udp_ports': [], 'defaults': {'tcp_ports': [22]}, 'groups': {}}
        cases = (('narrowed, port added', {}, {'group': 'ssh'}, ssh, {'tcp_ports': [22, 443, 445, 2222, 8006]}),
                 ('narrowed, port removed', {}, {'group': 'ssh'}, ssh, {'tcp_ports': [22, 2222, 8006]}),
                 ('narrowed, only its ports left', {}, {'group': 'ssh'}, ssh, only_ssh),
                 ('narrowed, group changed', {}, {'group': 'ssh'}, ssh, {'groups': {'ssh': {'tcp_ports': [445]}}}),
                 ('full, port added', only_ssh, {'tcp_ports': [22, 2222]}, ssh, {'tcp_ports': [22, 445, 2222]}),
                 ('full, protocol added', only_ssh, {'tcp_ports': [22, 2222]}, ssh, {'udp_ports': [21027]}),
                 ('mixed, both lists changed', {}, {'tcp_ports': [22], 'udp_ports': [21027]}, mixed,
                  {'tcp_ports': [22, 443], 'udp_ports': [21027, 22000]}))
        original = copy.deepcopy(self.grant)
        for name, grant, params, ports, change in cases:
            with self.subTest(change=name):
                self.grant.clear()
                self.grant.update({**copy.deepcopy(original), **grant})
                saved, contacts = self.partial({'network': 'lab', **params})
                self.assert_finishes_exactly(saved['batch_id'], contacts, ports, self.changed(**change))

    def test_withdrawing_a_port_matters_only_while_its_checks_are_unattempted(self):
        # The last case moves the unfinished TCP number to UDP, which the saved check never covered.
        cases = ((('tcp', 2222), {'group': 'ssh'}, {'tcp': [22, 2222], 'udp': []},
                  {'tcp_ports': [2222]}, {'tcp_ports': [22, 445]}),
                 (('udp', 21027), {'tcp_ports': [22], 'udp_ports': [21027]}, {'tcp': [22], 'udp': [21027]},
                  {'tcp_ports': []}, {'udp_ports': []}),
                 (('tcp', 22), {'tcp_ports': [22], 'udp_ports': [21027]}, {'tcp': [22], 'udp': [21027]},
                  {'udp_ports': []}, {'tcp_ports': [21027], 'udp_ports': [22, 21027]}))
        for pending, params, ports, finished_withdrawn, pending_withdrawn in cases:
            with self.subTest(pending=pending):
                batch, contacts = self.unfinished({'network': 'lab', **params}, pending)
                before, refusing = self.history(), self.changed(**pending_withdrawn)
                for key in ('batch_id', 'preview_batch_id'):
                    self.assertNotIn('error', self.without_contact({key: batch}, refusing))
                with patch.object(continuation, 'Scheduler', side_effect=AssertionError('collected')):
                    refused = self.without_contact({'continue_batch_id': batch}, refusing)
                self.assertIn('nothing was reserved or contacted', refused['error'])
                self.assertEqual(self.history(), before)
                self.assert_finishes_exactly(batch, contacts, ports, self.changed(**finished_withdrawn))

    def test_ssh_ports_by_number_or_group_on_every_route_contact_only_those_ports(self):
        routes = (lambda: self.handlers().check_endpoints({'network': 'lab', 'tcp_ports': [22, 2222]}),
                  lambda: self.handlers().check_endpoints({'network': 'lab', 'group': 'ssh'}),
                  lambda: self.handlers().command('check-endpoints lab --tcp-ports 2222,22'),
                  lambda: self.handlers().command('check-endpoints lab --group ssh'),
                  lambda: self.cli(['check-endpoints', 'lab', '--tcp-ports', '22,2222']),
                  lambda: self.cli(['check-endpoints', 'lab', '--group', 'ssh']))
        for index, route in enumerate(routes):
            with self.subTest(route=index):
                result, contacts = self.run_with(route)
                self.assertTrue(result['queryable'], result)
                self.assertEqual(result['selected_ports'], {'tcp': [22, 2222], 'udp': []})
                self.assertEqual({(protocol, port) for _, protocol, port in contacts}, SSH)
                self.assertEqual(len(contacts), 508)
                self.assertEqual({address for address, _, _ in contacts}, {f'192.168.1.{i}' for i in range(1, 255)})
                self.assertEqual(result['observation_count'], 512)
                self.assertEqual(result['state_counts']['unavailable'], 4)
                self.assertEqual(result['completion'], 'complete')
                batch = result['batch_id']
                page = json.loads(self.handlers().query({'view': 'endpoints', 'batch_id': batch, 'limit': 100}))
                self.assertEqual(page['total_count'], 512)
                self.assertEqual({row['collector'] for row in page['endpoints']}, {'tcp_endpoint'})
                with storage.Store(self.policy()) as store:
                    rows = store.connection.execute(
                        'SELECT e.protocol,e.port,p.diagnostic_code FROM endpoint_observations e '
                        'JOIN probes p ON p.id=e.probe_id WHERE p.batch_id=?', (batch,)).fetchall()
                self.assertEqual({(row[0], row[1]) for row in rows}, SSH)
                self.assertEqual(sum(row[2] == 'destination_excluded' for row in rows), 4)
                before = self.history()
                resumed = self.without_contact({'batch_id': batch})
                self.assertTrue(resumed['queryable'] and not resumed['collection_performed'], resumed)
                self.assertEqual(resumed['selected_ports'], {'tcp': [22, 2222], 'udp': []})
                preview = self.without_contact({'preview_batch_id': batch})
                self.assertEqual((preview['state'], preview['selected_ports']),
                                 ('exhausted', {'tcp': [22, 2222], 'udp': []}))
                self.assertEqual(self.history(), before)

    def test_nondefault_udp_only_mixed_and_omitted_selections_never_add_a_protocol(self):
        everything = {('tcp', 22), ('tcp', 445), ('tcp', 2222), ('tcp', 8006), ('udp', 21027)}
        cases = (({'group': 'smb'}, {('tcp', 445)}, 'tcp_endpoint'),
                 ({'udp_ports': [21027]}, {('udp', 21027)}, 'endpoint'),
                 ({'tcp_ports': [445], 'udp_ports': [21027]}, {('tcp', 445), ('udp', 21027)}, 'endpoint'),
                 ({'group': 'sync'}, {('tcp', 8006), ('udp', 21027)}, 'endpoint'),
                 ({'tcp_ports': [22, 445, 2222, 8006]}, everything - {('udp', 21027)}, 'tcp_endpoint'),
                 ({}, {('tcp', 22), ('tcp', 8006)}, 'tcp_endpoint'))
        for params, expected, collector in cases:
            with self.subTest(params=params):
                result, contacts = self.check({'network': 'lab', **params})
                self.assertTrue(result['queryable'], result)
                self.assertEqual({(protocol, port) for _, protocol, port in contacts}, expected)
                self.assertEqual(len(contacts), 254 * len(expected))
                page = json.loads(self.handlers().query({'view': 'endpoints', 'batch_id': result['batch_id']}))
                self.assertEqual({row['collector'] for row in page['endpoints']}, {collector})
                self.assertTrue(self.without_contact({'batch_id': result['batch_id']})['queryable'])
        # Without configured defaults, an omitted selection still means every allowed port.
        del self.grant['defaults']
        result, contacts = self.check({'network': 'lab'})
        self.assertEqual({(protocol, port) for _, protocol, port in contacts}, everything)
        self.assertEqual(len(contacts), 254 * 5)

    def test_plan_shows_the_exact_ports_without_contact_or_a_store(self):
        for call in (lambda: self.without_contact({'network': 'lab', 'group': 'ssh', 'plan_only': True}),
                     lambda: json.loads(self.handlers().command('check-endpoints lab --plan-only --group ssh')),
                     lambda: self.cli(['check-endpoints', 'lab', '--tcp-ports', '22,2222', '--plan-only'])):
            with patch.object(transport.socket, 'socket', side_effect=AssertionError('plan contact')), \
                    patch.object(endpoints, 'Scheduler', side_effect=AssertionError('plan collected')):
                self.assertEqual(call(), {
                    'network': 'lab', 'scope_value': '192.168.1.0/24', 'selected_ports': {'tcp': [22, 2222], 'udp': []},
                    'eligible_count': 508, 'excluded_count': 4, 'observation_count': 512, 'stage': 'plan',
                    'collection_performed': False, 'persisted': False})
        self.assertEqual(self.without_contact({'network': 'lab', 'plan_only': True})['selected_ports'],
                         {'tcp': [22, 8006], 'udp': []})
        self.assertEqual(list(self.home.rglob('*.sqlite3')), [])

    def test_a_plan_needs_room_for_its_own_answer_but_effects_need_room_for_recovery(self):
        ceiling = config.Limits().output_bytes
        request = {'network': 'lab', 'group': 'ssh'}
        plan = self.without_contact({**request, 'plan_only': True})
        needed = len(storage.response_json(plan, ceiling))
        recovery = len(storage.response_json({
            **endpoints._receipt('0' * 36), 'stage': 'projection', 'completion': 'complete',
            'error': endpoints.longest_recovery_error(self.policy())}, ceiling))
        self.assertLess(needed, recovery - 1)
        routes = (lambda: self.without_contact({**request, 'plan_only': True}),
                  lambda: json.loads(self.handlers().command('check-endpoints lab --group ssh --plan-only')),
                  lambda: self.cli(['check-endpoints', 'lab', '--group', 'ssh', '--plan-only']))
        for limit in (needed - 1, needed, recovery - 1):
            self.raw['limits'] = {'output_bytes': limit}
            for index, route in enumerate(routes):
                with self.subTest(limit=limit, route=index), \
                        patch.object(transport.socket, 'socket', side_effect=AssertionError('plan contact')), \
                        patch.object(endpoints, 'Scheduler', side_effect=AssertionError('plan collected')), \
                        patch.object(endpoints, 'Store', side_effect=AssertionError('plan opened the store')):
                    result = route()
                    if limit >= needed:
                        self.assertEqual(result, plan)
                    else:
                        self.assertTrue(result['error'].startswith('atlas state or bounds:'), result)
                        self.assertNotIn('selected_ports', result)
        self.assertIn('endpoint_ports', self.without_contact(
            {'network': 'lab', 'tcp_ports': [443], 'plan_only': True})['error'])

        def assert_effects_refused(*requests):
            for limit in (needed, recovery - 1):
                self.raw['limits'] = {'output_bytes': limit}
                for params in requests:
                    with self.subTest(limit=limit, params=params), \
                            patch.object(endpoints, 'Scheduler', side_effect=AssertionError('collected')), \
                            patch.object(continuation, 'Scheduler', side_effect=AssertionError('continued')):
                        result = self.without_contact(params)
                        self.assertTrue(result['error'].startswith('atlas state or bounds:'), result)
                        self.assertFalse(result['persisted'])

        assert_effects_refused(request, {**request, 'plan_only': False})
        self.assertFalse(self.policy().database.exists())
        # Resuming this batch would write its missing projection.
        with patch.object(endpoints, '_project', side_effect=sqlite3.OperationalError('interrupted')):
            self.raw['limits'] = {'operation_timeout_seconds': 2, 'host_timeout_seconds': 1}
            pending = self.check(request, SyntheticSockets(lambda address, port: 'filtered'))[0]
        self.assertTrue(pending['persisted'] and not pending['projected'], pending)
        before = self.history()
        assert_effects_refused(request, {'batch_id': pending['batch_id']})
        self.assertEqual(self.history(), before)
        saved = self.partial(request)[0]['batch_id']
        before = self.history()
        assert_effects_refused(*({key: saved} for key in RECOVERY_KEYS))
        self.assertEqual(self.history(), before)

    def test_only_the_selected_grid_is_charged_and_an_oversized_default_is_never_truncated(self):
        del self.grant['defaults']
        self.grant['tcp_ports'] = [22, 2222, *range(8000, 8020)]
        self.grant['groups'] = {'ssh': {'tcp_ports': [22, 2222]}}
        refused = self.without_contact({'network': 'lab'})
        self.assertIn('limits.observations', refused['error'])
        self.assertIn('select fewer ports', refused['error'])
        self.assertFalse(self.policy().database.exists())
        self.raw['limits'] = {'observations': 512}
        result, contacts = self.check({'network': 'lab', 'group': 'ssh'})
        self.assertTrue(result['queryable'], result)
        self.assertEqual(len(contacts), 508)
        before = self.history()
        for plan in ({}, {'plan_only': True}):
            over = self.without_contact({'network': 'lab', 'tcp_ports': [22, 2222, 8000], **plan})
            self.assertIn('limits.observations', over['error'])
        self.assertEqual(self.history(), before)
        # Per-protocol ceilings stay as they were, whatever the budget.
        self.assertIn('1..32', self.without_contact(
            {'network': 'lab', 'tcp_ports': list(range(8000, 8033))})['error'])

    def test_invalid_empty_ambiguous_and_unauthorized_selections_have_no_effects(self):
        self.grant['groups']['old'] = {'tcp_ports': [22, 23]}
        cases = (({'tcp_ports': []}, 'tcp_ports:'), ({'udp_ports': []}, 'udp_ports:'),
                 ({'tcp_ports': [22], 'udp_ports': []}, 'udp_ports:'),
                 ({'tcp_ports': None}, 'tcp_ports:'), ({'tcp_ports': '22'}, 'tcp_ports:'),
                 ({'tcp_ports': 22}, 'tcp_ports:'), ({'tcp_ports': ['22']}, 'tcp_ports:'),
                 ({'tcp_ports': [True]}, 'tcp_ports:'), ({'tcp_ports': [22.0]}, 'tcp_ports:'),
                 ({'tcp_ports': [[22]]}, 'tcp_ports:'), ({'tcp_ports': [0]}, 'tcp_ports:'),
                 ({'tcp_ports': [65536]}, 'tcp_ports:'), ({'tcp_ports': [22, 22]}, 'tcp_ports:'),
                 ({'tcp_ports': [443]}, 'endpoint_ports'), ({'tcp_ports': [22, 443]}, 'endpoint_ports'),
                 ({'tcp_ports': [4403]}, 'endpoint_ports'), ({'udp_ports': [7]}, 'endpoint_udp_ports'),
                 # Allowed for the other protocol only.
                 ({'tcp_ports': [21027]}, 'endpoint_ports'), ({'udp_ports': [22]}, 'endpoint_udp_ports'),
                 ({'group': 'ssh', 'tcp_ports': [22]}, 'not both'),
                 ({'group': 'sync', 'udp_ports': [21027]}, 'not both'),
                 ({'group': 'PRIVATE'}, 'group:'), ({'group': ''}, 'group:'), ({'group': ['ssh']}, 'group:'),
                 ({'group': 'PRIVATE;id'}, 'group:'), ({'group': None}, 'group:'), ({'group': 'SSH'}, 'group:'),
                 # A group naming a port that is not allowed grants nothing, not even its allowed part.
                 ({'group': 'old'}, 'group tcp_ports:'),
                 ({'plan_only': 1}, 'plan_only:'), ({'ports': [22]}, 'endpoint arguments:'),
                 ({'network': 'elsewhere', 'tcp_ports': [22]}, 'network:'))
        for existing in (False, True):
            if existing:
                self.assertTrue(self.check({'network': 'lab', 'group': 'smb'})[0]['queryable'])
            before = self.history() if existing else None
            for params, reason in cases:
                with self.subTest(params=params, existing=existing), \
                        patch.object(endpoints, 'Scheduler', side_effect=AssertionError('collected')), \
                        patch.object(endpoints, 'Store', side_effect=AssertionError('opened the store')):
                    result = self.without_contact({'network': 'lab', **params})
                    self.assertIn(reason, result['error'])
                    self.assertFalse(result['persisted'] or result['applied'])
                    for private in ('PRIVATE', str(self.home), '443', '65536'):
                        self.assertNotIn(private, json.dumps(result))
            self.assertEqual(self.policy().database.exists(), existing)
            self.assertEqual(self.history() if existing else None, before)

    def test_defaults_outside_the_grant_refuse_the_omitted_check_only(self):
        self.grant['defaults'] = {'tcp_ports': [22, 443]}
        refused = self.without_contact({'network': 'lab'})
        self.assertIn('network.endpoints.defaults.tcp_ports', refused['error'])
        self.assertFalse(self.policy().database.exists())
        self.assertTrue(self.check({'network': 'lab', 'group': 'ssh'})[0]['queryable'])

    def test_cli_and_slash_text_refuse_instead_of_guessing(self):
        cases = ((['--tcp-ports', ''], 'tcp_ports:'), (['--tcp-ports', '22,'], 'tcp_ports:'),
                 (['--tcp-ports', '22-2222'], 'tcp_ports:'), (['--tcp-ports', '022'], 'tcp_ports:'),
                 (['--tcp-ports', '0'], 'tcp_ports:'), (['--tcp-ports', 'PRIVATE'], 'tcp_ports:'),
                 (['--tcp-ports', '22', '--tcp-ports', '2222'], 'once'), (['--udp-ports', 'ssh'], 'udp_ports:'),
                 (['--group', 'ssh', '--group', 'smb'], 'once'),
                 (['--group', 'ssh', '--udp-ports', '21027'], 'not both'),
                 (['--tcp-ports', '443'], 'endpoint_ports'), (['--group', 'PRIVATE'], 'group:'))
        with patch.object(transport.socket, 'socket', side_effect=AssertionError('unexpected contact')):
            for words, reason in cases:
                with self.subTest(words=words):
                    results = [self.cli(['check-endpoints', 'lab', *words])]
                    if '' not in words:
                        results.append(json.loads(self.handlers().command(' '.join(['check-endpoints lab', *words]))))
                    for result in results:
                        self.assertIn(reason, result['error'])
                        self.assertFalse(result['persisted'])
                        self.assertNotIn('PRIVATE', json.dumps(result))
            for text in ('lab extra', 'lab --group', 'lab --tcp-ports', 'lab --tcp-ports=22', 'lab 22 2222',
                         'lab --tcp-ports 22, 2222', 'lab --port 22'):
                with self.subTest(text=text):
                    result = json.loads(self.handlers().command('check-endpoints ' + text))
                    self.assertIn('error', result)
                    self.assertFalse(result['applied'])
            for command in ('resume', 'preview', 'continue'):
                self.assertIn('usage', json.loads(
                    self.handlers().command(command + '-endpoints saved-batch --group ssh')))
        self.assertFalse(self.policy().database.exists())

    def test_policy_lists_groups_and_defaults_strictly_without_granting(self):
        scope, = json.loads(self.handlers().command('status'))['configured_scopes']
        self.assertEqual(scope['endpoint_ports'], [22, 445, 2222, 8006])
        self.assertEqual(scope['endpoint_defaults'], {'tcp_ports': [22, 8006], 'udp_ports': []})
        self.assertEqual(scope['endpoint_groups'][1:], [
            {'name': 'ssh', 'ports': {'tcp_ports': [22, 2222], 'udp_ports': []}},
            {'name': 'sync', 'ports': {'tcp_ports': [8006], 'udp_ports': [21027]}}])
        valid = copy.deepcopy(self.grant)
        for named in ({}, {'tcp_ports': []}, [22], None, {'tcp_ports': [4403]}, {'udp_ports': [7]},
                      {'udp_ports': [19]}, {'udp_ports': [4403]}, {'tcp_ports': [22, 22]}, {'tcp_ports': ['22']},
                      {'tcp_ports': list(range(100, 133))}, {'tcp_ports': [22], 'enabled': True}):
            for setting in ({'defaults': named}, {'groups': {'ssh': named}}):
                for enabled in (True, False):
                    self.grant.clear()
                    self.grant.update({**valid, **setting, 'enabled': enabled})
                    with self.subTest(setting=setting, enabled=enabled), \
                            self.assertRaisesRegex(config.ConfigError, r'network\.endpoints\.(defaults|groups\.ssh)'):
                        self.policy()
        for groups in ([], {'bad name': {'tcp_ports': [22]}}, {f'g{i}': {'tcp_ports': [22]} for i in range(33)}):
            self.grant.clear()
            self.grant.update({**valid, 'groups': groups})
            with self.subTest(groups=str(groups)[:40]), self.assertRaises(config.ConfigError):
                self.policy()
        # Pausing leaves no grant, default or group in effect. Groups alone enable nothing.
        self.grant.clear()
        self.grant.update({**valid, 'enabled': False})
        network, = self.policy().networks
        self.assertEqual((network.endpoint_methods, network.endpoint_defaults, network.endpoint_groups), ((), None, ()))
        self.assertIn('network.endpoints', self.without_contact({'network': 'lab', 'group': 'ssh'})['error'])
        self.grant.clear()
        self.grant.update({'enabled': True, 'groups': valid['groups']})
        with self.assertRaisesRegex(config.ConfigError, 'nonempty'):
            self.policy()

    def test_partial_selection_resumes_and_continues_exactly_its_own_remaining_grid(self):
        original = endpoints._project
        with patch.object(endpoints, '_project', side_effect=sqlite3.OperationalError('interrupted')):
            self.raw['limits'] = {'operation_timeout_seconds': 2, 'host_timeout_seconds': 1}
            first, contacts = self.check({'network': 'lab', 'group': 'ssh'}, SyntheticSockets(
                lambda address, port: 'closed' if address == '192.168.1.1' else 'filtered'))
        self.assertIs(endpoints._project, original)
        self.assertTrue(first['persisted'] and not first['projected'], first)
        batch = first['batch_id']
        self.assertTrue(self.without_contact({'batch_id': batch})['queryable'])
        before = self.history()
        preview = self.without_contact({'preview_batch_id': batch})
        self.assertEqual(preview['selected_ports'], {'tcp': [22, 2222], 'udp': []})
        self.assertEqual((preview['progress']['total'], preview['progress']['excluded']), (512, 4))
        self.assertEqual(preview['progress']['still_unattempted'], 508 - len(contacts))
        self.assertEqual(self.history(), before)
        for key in RECOVERY_KEYS:
            for change in ({'tcp_ports': [445]}, {'group': 'smb'}, {'udp_ports': [21027]}, {'plan_only': True},
                           {'network': 'lab'}):
                with self.subTest(key=key, change=change):
                    self.assertIn('keeps its own ports', self.without_contact({key: batch, **change})['error'])
        self.assertEqual(self.history(), before)
        # Names and defaults are not authority; the saved ports stay as they were.
        self.grant['groups'] = {'ssh': {'tcp_ports': [445]}}
        self.grant['defaults'] = {'udp_ports': [21027]}
        self.raw['limits'] = {}
        second, new = self.check({'continue_batch_id': batch})
        self.assertTrue(second['queryable'] and second['collection_performed'], second)
        self.assertEqual(second['selected_ports'], {'tcp': [22, 2222], 'udp': []})
        self.assertEqual({(protocol, port) for _, protocol, port in new | contacts}, SSH)
        self.assertFalse(new & contacts)
        self.assertEqual(len(new) + len(contacts), 508)
        self.assertNotIn('endpoint_selection', self.event(second['batch_id']))
        final = self.without_contact({'preview_batch_id': second['batch_id']})
        self.assertEqual((final['state'], final['progress']['runs']), ('exhausted', 2))
        history = self.history()
        for params in ({'continue_batch_id': batch}, {'batch_id': second['batch_id']}):
            repeated = self.without_contact(params)
            self.assertTrue(repeated['queryable'] and not repeated['collection_performed'], repeated)
            self.assertEqual(repeated['batch_id'], second['batch_id'])
        self.assertEqual(self.history(), history)

    def test_saved_work_needs_its_owner_and_network_but_only_new_contact_needs_its_ports(self):
        first, _ = self.partial({'network': 'lab', 'group': 'ssh'})
        second, _ = self.check({'continue_batch_id': first['batch_id']},
                               SyntheticSockets(lambda address, port: 'filtered'))
        self.assertGreater(second['state_counts']['not_started'], 0)
        before, rows = self.history(), json.loads(self.handlers().query({'view': 'endpoints'}))
        shared = {**self.raw, 'store': {'shared_sqlite_path': str(self.policy().database)}}
        # A foreign profile stays refused even with the same network and every port open to it.
        choosing = copy.deepcopy(shared)
        choosing['networks']['lab']['endpoints']['choose_tcp_ports'] = True
        lost = (('cidr', self.changed({'cidr': '192.168.2.0/24'})),
                ('smaller cidr', self.changed({'cidr': '192.168.1.0/25'})),
                ('removed', self.policy({**self.raw, 'networks': {}})),
                ('foreign', self.policy(shared, self.home / 'foreign')),
                ('foreign, choosing', self.policy(choosing, self.home / 'foreign')))
        withdrawn = (('port revoked', self.changed(tcp_ports=[22, 445, 8006])),
                     ('moved to udp', self.changed(tcp_ports=[], udp_ports=[22, 2222])),
                     ('udp choice only', self.changed(tcp_ports=[], choose_udp_ports=True)),
                     ('disabled', self.changed(enabled=False)),
                     ('disabled choice', self.changed(enabled=False, choose_tcp_ports=True)))
        for name, policy in (*lost, *withdrawn):
            self.assertEqual(policy.database, self.policy().database)
            self.assertEqual(json.loads(self.handlers(policy).query({'view': 'endpoints'})), rows)
            for batch in (first['batch_id'], second['batch_id']):
                for key in RECOVERY_KEYS:
                    with self.subTest(policy=name, key=key, batch=batch):
                        answer = self.without_contact({key: batch}, policy)
                        # Continuing the first batch again only recovers its saved successor.
                        contact = key == 'continue_batch_id' and batch == second['batch_id']
                        self.assertEqual('error' in answer, (name, policy) in lost or contact, answer)
                        self.assertFalse(answer.get('collection_performed'), answer)
            self.assertEqual(self.history(), before)
        self.assertEqual(self.without_contact({'preview_batch_id': second['batch_id']})['state'], 'ready')

    def test_port_choice_checks_named_ports_on_every_route_without_listing_them(self):
        self.grant.clear()
        self.grant.update(enabled=True, choose_tcp_ports=True)
        scope, = json.loads(self.handlers().command('status'))['configured_scopes']
        self.assertEqual((scope['endpoint_ports'], scope['endpoint_choose_tcp_ports'],
                          scope['endpoint_choose_udp_ports']), ([], True, False))
        routes = ((lambda: self.handlers().check_endpoints({'network': 'lab', 'tcp_ports': [22, 2222]}), SSH),
                  (lambda: self.handlers().command('check-endpoints lab --tcp-ports 445'), {('tcp', 445)}),
                  (lambda: self.cli(['check-endpoints', 'lab', '--tcp-ports', '2222,22']), SSH))
        for index, (route, expected) in enumerate(routes):
            with self.subTest(route=index):
                result, contacts = self.run_with(route)
                self.assertTrue(result['queryable'], result)
                self.assertEqual({(protocol, port) for _, protocol, port in contacts}, expected)
                self.assertEqual(len(contacts), 254 * len(expected))
        plan = self.without_contact({'network': 'lab', 'tcp_ports': [3389], 'plan_only': True})
        self.assertEqual((plan['selected_ports'], plan['eligible_count']), ({'tcp': [3389], 'udp': []}, 254))
        before = self.history()
        too_many = list(range(8000, 8017))
        for params, reason in (({}, 'name the ports'), ({'plan_only': True}, 'name the ports'),
                               ({'tcp_ports': [4403]}, 'endpoint_choose_tcp_ports'),
                               ({'tcp_ports': [22, 4403]}, 'endpoint_choose_tcp_ports'),
                               # Each protocol has its own switch.
                               ({'udp_ports': [21027]}, 'endpoint_choose_udp_ports'),
                               ({'tcp_ports': [22], 'udp_ports': [53]}, 'endpoint_choose_udp_ports'),
                               ({'tcp_ports': too_many}, 'limits.observations'),
                               ({'tcp_ports': list(range(8000, 8033))}, '1..32'),
                               ({'tcp_ports': [22], 'choose_tcp_ports': True}, 'endpoint arguments:')):
            with self.subTest(params=params):
                self.assertIn(reason, self.without_contact({'network': 'lab', **params})['error'])
        self.assertEqual(self.history(), before)
        self.grant.update(choose_tcp_ports=False, choose_udp_ports=True)
        result, contacts = self.check({'network': 'lab', 'udp_ports': [53]})
        self.assertEqual({(protocol, port) for _, protocol, port in contacts}, {('udp', 53)})
        for params in ({'udp_ports': [7]}, {'udp_ports': [19]}, {'udp_ports': [4403]}, {'tcp_ports': [22]}):
            self.assertIn('must be allowed', self.without_contact({'network': 'lab', **params})['error'])

    def test_port_choice_keeps_listed_ports_defaults_and_groups_as_bounded_shorthand(self):
        del self.grant['defaults']
        self.grant['choose_tcp_ports'] = True
        self.grant['groups'] = {'web': {'tcp_ports': [80, 443]}}
        listed = {('tcp', 22), ('tcp', 445), ('tcp', 2222), ('tcp', 8006), ('udp', 21027)}
        for params, expected in (({}, listed), ({'group': 'web'}, {('tcp', 80), ('tcp', 443)})):
            with self.subTest(params=params):
                _, contacts = self.check({'network': 'lab', **params})
                self.assertEqual({(protocol, port) for _, protocol, port in contacts}, expected)
        self.grant['defaults'] = {'tcp_ports': [3389]}
        _, contacts = self.check({'network': 'lab'})
        self.assertEqual({(protocol, port) for _, protocol, port in contacts}, {('tcp', 3389)})

    def test_port_choice_is_a_strict_private_network_setting(self):
        listed, chosen = self.policy().networks[0], self.changed(choose_tcp_ports=True).networks[0]
        # An existing restricted list means what it did; only the new switch widens it.
        self.assertFalse(listed.endpoint_allows('tcp', 443) or listed.endpoint_allows('udp', 22000))
        self.assertTrue(chosen.endpoint_allows('tcp', 443))
        self.assertFalse(chosen.endpoint_allows('udp', 443) or chosen.endpoint_allows('tcp', 4403))
        for value in (1, 'true', None, [22]):
            for key in ('choose_tcp_ports', 'choose_udp_ports'):
                with self.subTest(key=key, value=value), self.assertRaisesRegex(config.ConfigError, key):
                    self.changed(**{key: value})
        for cidr in ('192.0.2.0/24', '8.8.8.0/24', '100.64.0.0/24', '2001:db8::/64'):
            for allow_public in (False, True):
                for enabled in (True, False):
                    with self.subTest(cidr=cidr, allow_public=allow_public, enabled=enabled), \
                            self.assertRaisesRegex(config.ConfigError, 'private or link-local'):
                        self.changed({'cidr': cidr, 'allow_public': allow_public}, enabled=enabled,
                                     choose_tcp_ports=True)
        # Listed ports keep working on a deliberately public network.
        public = self.changed({'cidr': '192.0.2.0/24', 'allow_public': True}, choose_tcp_ports=False)
        self.assertEqual(self.without_contact({'network': 'lab', 'group': 'ssh', 'plan_only': True},
                                              public)['selected_ports'], {'tcp': [22, 2222], 'udp': []})
        self.assertIn('must be allowed', self.without_contact({'network': 'lab', 'tcp_ports': [443]}, public)['error'])
        paused = self.changed(enabled=False, choose_tcp_ports=True)
        self.assertFalse(paused.networks[0].endpoints_enabled)
        self.assertIn('network.endpoints', self.without_contact({'network': 'lab', 'tcp_ports': [22]}, paused)['error'])

    def test_withdrawn_port_choice_stops_unfinished_work_and_never_returns_from_a_record(self):
        listed = copy.deepcopy(self.grant)
        self.grant['choose_tcp_ports'] = True
        saved, contacts = self.partial({'network': 'lab', 'tcp_ports': [3389]})
        del self.grant['choose_tcp_ports']
        self.assertEqual(self.grant, listed)
        before = self.history()
        refused = self.without_contact({'continue_batch_id': saved['batch_id']})
        self.assertIn('network.endpoints.tcp_ports', refused['error'])
        self.assertIn('must be allowed', self.without_contact({'network': 'lab', 'tcp_ports': [3389]})['error'])
        self.assertEqual(self.history(), before)
        # Listing just that port is enough; the saved check does not need the switch back.
        self.assert_finishes_exactly(saved['batch_id'], contacts, {'tcp': [3389], 'udp': []},
                                     self.changed(tcp_ports=[3389]))

    def tampered(self, batch, *statements):
        with storage.Store(self.policy(), writable=True) as store, store.transaction():
            for trigger in ('audit_events_UPDATE', 'audit_events_DELETE', 'probes_DELETE',
                            'endpoint_observations_DELETE'):
                store.connection.execute(f'DROP TRIGGER IF EXISTS immutable_{trigger}')
            for sql, *values in statements:
                store.connection.execute(sql, (*values, batch))

    def assert_refused(self, batch):
        before = self.history()
        for key in RECOVERY_KEYS:
            result = self.without_contact({key: batch})
            self.assertIn('error', result, key)
            self.assertFalse(result.get('queryable') or result.get('collection_performed'), result)
        self.assertEqual(self.history(), before)

    def test_altered_selection_records_and_evidence_refuse_every_saved_operation(self):
        update = "UPDATE audit_events SET details_json=? WHERE action='batch_stored' AND batch_id=?"
        drop_port = (('DELETE FROM endpoint_observations WHERE port=2222 AND probe_id IN '
                      '(SELECT id FROM probes WHERE batch_id=?)',),
                     ("DELETE FROM probes WHERE probe_name LIKE 'tcp_2222_%' AND batch_id=?",))
        saved, _ = self.partial({'network': 'lab', 'group': 'ssh'})
        event = self.event(saved['batch_id'])
        self.assertEqual(event, {'completion': 'partial', 'probe_count': 512,
                                 'endpoint_selection': {'tcp': [22, 2222], 'udp': []}})
        def changed(**parts):
            return storage.encode({**event, 'endpoint_selection': {**event['endpoint_selection'], **parts}})
        texts = {'other ports': changed(tcp=[445, 8006]), 'fewer ports': changed(tcp=[22]),
                 'more ports': changed(tcp=[22, 445, 2222]), 'wrong protocol': changed(tcp=[], udp=[22, 2222]),
                 'empty': changed(tcp=[]), 'boolean port': changed(tcp=[True, 22, 2222]),
                 'extra field': changed(note='x'), 'wrong shape': storage.encode({'endpoint_selection': [22]}),
                 'not json': 'endpoint_selection',
                 'count': storage.encode({**event, 'probe_count': 511}),
                 'record and count removed': storage.encode({'completion': event['completion']}),
                 'completion': storage.encode({**event, 'completion': 'complete'})}
        for name, text in texts.items():
            with self.subTest(change=name):
                batch = self.partial({'network': 'lab', 'group': 'ssh'})[0]['batch_id']
                self.tampered(batch, (update, text))
                self.assert_refused(batch)
        duplicate = ("INSERT INTO audit_events SELECT 'second-'||id,operation_id,batch_id,timestamp,actor,action,"
                     "entity_id,details_json FROM audit_events WHERE action='batch_stored' AND batch_id=?",)
        for name, statements in (('event deleted', (('DELETE FROM audit_events WHERE batch_id=?',),)),
                                 ('event repeated', (duplicate,)), ('probes of one port deleted', drop_port),
                                 # A count that fits the smaller evidence still contradicts the listed ports.
                                 ('port and count removed', (
                                     *drop_port, (update, storage.encode({**event, 'probe_count': 256}))))):
            with self.subTest(change=name):
                batch = self.partial({'network': 'lab', 'group': 'ssh'})[0]['batch_id']
                self.tampered(batch, *statements)
                self.assert_refused(batch)

    def test_batches_saved_before_ports_were_listed_keep_their_ports_or_refuse_as_damaged(self):
        update = "UPDATE audit_events SET details_json=? WHERE action='batch_stored' AND batch_id=?"
        full = {'tcp_ports': [22, 2222], 'udp_ports': [], 'groups': {}, 'defaults': {'tcp_ports': [22]}}
        self.grant.update(full)

        def older():
            """The released format: the same evidence, whose event has a count but no ports."""
            saved, contacts = self.partial({'network': 'lab', 'tcp_ports': [22, 2222]})
            event = self.event(saved['batch_id'])
            text = storage.encode({key: event[key] for key in ('completion', 'probe_count')})
            self.tampered(saved['batch_id'], (update, text))
            return saved['batch_id'], contacts
        ssh = {'tcp': [22, 2222], 'udp': []}
        for change in ({}, {'tcp_ports': [22, 445, 2222]}, {'udp_ports': [21027]}):
            with self.subTest(change=change):
                batch, contacts = older()
                self.assert_finishes_exactly(batch, contacts, ssh, self.changed(**change))
        batch, _ = older()
        withdrawn = self.changed(tcp_ports=[22])
        self.assertEqual(self.without_contact({'preview_batch_id': batch}, withdrawn)['selected_ports'], ssh)
        self.assertIn('network.endpoints.tcp_ports',
                      self.without_contact({'continue_batch_id': batch}, withdrawn)['error'])
        # Lost evidence never turns an older full check into a smaller one, whatever is allowed now.
        for name, probes in (('one port', "probe_name LIKE 'tcp_2222_%'"), ('one address', "probe_name='tcp_22_9'")):
            batch, _ = older()
            self.tampered(batch, ('DELETE FROM endpoint_observations WHERE probe_id IN (SELECT id FROM probes WHERE ' +
                                  probes + ' AND batch_id=?)',), ('DELETE FROM probes WHERE ' + probes +
                                                                  ' AND batch_id=?',))
            for ports in ([22, 2222], [22]):
                with self.subTest(lost=name, allowed=ports):
                    self.grant['tcp_ports'] = ports
                    self.assert_refused(batch)
            self.grant.update(full)

    def test_showing_ports_never_makes_a_sufficient_byte_limit_insufficient(self):
        # Continue builds this preview before it reserves work, so the limit matters there too.
        params = {'preview_batch_id': self.partial({'network': 'lab', 'group': 'ssh'})[0]['batch_id']}
        full = self.without_contact(params)
        bare = {name: value for name, value in full.items() if name != 'selected_ports'}
        self.assertNotEqual(full, bare)
        exact = len(storage.response_json(full, config.Limits().output_bytes))
        for limit, expected in ((exact, full), (exact - 1, bare)):
            with self.subTest(limit=limit):
                raw = {**self.raw, 'limits': {**self.raw['limits'], 'output_bytes': limit}}
                self.assertEqual(self.without_contact(params, self.policy(raw)), expected)

    def test_batches_of_every_listed_port_record_the_same_ports_however_they_were_named(self):
        defaults, groups = self.grant.pop('defaults'), self.grant.pop('groups')
        result, contacts = self.partial({'network': 'lab'})
        batch = result['batch_id']
        recorded = {'probe_count': 1280, 'endpoint_selection': {'tcp': [22, 445, 2222, 8006], 'udp': [21027]}}
        self.assertEqual(self.event(batch), {'completion': 'partial', **recorded})
        self.grant.update(defaults=defaults, groups=groups)
        before = self.history()
        resumed = self.without_contact({'batch_id': batch})
        self.assertTrue(resumed['queryable'], resumed)
        self.assertEqual(resumed['selected_ports'], {'tcp': [22, 445, 2222, 8006], 'udp': [21027]})
        self.assertEqual(self.history(), before)
        self.raw['limits'] = {}
        second, new = self.check({'continue_batch_id': batch})
        self.assertTrue(second['queryable'], second)
        self.assertEqual(len(new) + len(contacts), 254 * 5)
        self.assertFalse(new & contacts)
        named, _ = self.check({'network': 'lab', 'tcp_ports': [8006, 445, 2222, 22], 'udp_ports': [21027]})
        self.assertEqual(self.event(named['batch_id']), {'completion': 'complete', **recorded})


if __name__ == '__main__':
    unittest.main()
