#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Selected ports through registered native routes, then a cold owner and a foreign reader."""
import json
import os
from pathlib import Path
import socket
import sys
from unittest.mock import patch

from cumulative_acceptance import NativeAtlas
from native_host_acceptance import _modules
from network_guard import deny_network
from synthetic_sockets import SyntheticSockets

SSH = {'tcp': [22, 2222], 'udp': []}


def contacts(fixture):
    assert all(sock.closed for sock in fixture.sockets) and fixture.peak <= 4
    calls = [(a, 'udp' if kind == socket.IPPROTO_UDP else 'tcp', p) for _, a, kind, p in fixture.protocol_calls]
    assert len(calls) == len(set(calls))
    return set(calls)


def collect(atlas, scratch):
    schedule, transport, capability, _ = _modules()
    assert schedule.__package__ is not None
    endpoints = sys.modules[schedule.__package__ + '.endpoints']

    def run(call, fixture=None):
        fixture = fixture or SyntheticSockets()
        with fixture.install(schedule, transport, capability), patch.object(endpoints, 'time', fixture.clock):
            result = call()
        assert result['queryable'] and result['collection_performed'], result
        return result, contacts(fixture)

    database = scratch / 'shared.sqlite3'
    scope, = atlas.slash('status')['configured_scopes']
    assert scope['endpoint_ports'] == [22, 445, 2222, 8006] and scope['endpoint_udp_ports'] == [21027]
    assert scope['endpoint_defaults'] == {'tcp_ports': [22, 8006], 'udp_ports': []}
    for plan in (atlas.tool('network_check_endpoints', {'network': 'lab', 'tcp_ports': [22, 2222], 'plan_only': True}),
                 atlas.slash('check-endpoints lab --group ssh --plan-only'),
                 atlas.cli(['check-endpoints', 'lab', '--group', 'ssh', '--plan-only'])):
        assert plan['selected_ports'] == SSH and not plan['persisted'], plan
        assert (plan['eligible_count'], plan['excluded_count']) == (508, 4), plan
    for refused in (atlas.tool('network_check_endpoints', {'network': 'lab', 'tcp_ports': [443]}),
                    atlas.tool('network_check_endpoints', {'network': 'lab', 'group': 'ssh', 'tcp_ports': [22]}),
                    atlas.slash('check-endpoints lab --group unknown'),
                    atlas.cli(['check-endpoints', 'lab', '--udp-ports', '22'], expected_code=2)):
        assert 'error' in refused and not refused.get('persisted'), refused
    assert not database.exists()

    routes = (lambda: atlas.tool('network_check_endpoints', {'network': 'lab', 'tcp_ports': [22, 2222]}),
              lambda: atlas.slash('check-endpoints lab --group ssh'),
              lambda: atlas.cli(['check-endpoints', 'lab', '--tcp-ports', '22,2222']))
    for route in routes:
        receipt, calls = run(route)
        assert receipt['selected_ports'] == SSH and receipt['observation_count'] == 512, receipt
        assert receipt['state_counts']['unavailable'] == 4 and receipt['completion'] == 'complete', receipt
        assert len(calls) == 508 and {(protocol, port) for _, protocol, port in calls} == {('tcp', 22), ('tcp', 2222)}
    for route, expected in (
            (lambda: atlas.slash('check-endpoints lab --group smb'), {('tcp', 445)}),
            (lambda: atlas.cli(['check-endpoints', 'lab', '--udp-ports', '21027']), {('udp', 21027)}),
            (lambda: atlas.tool('network_check_endpoints', {'network': 'lab', 'group': 'sync'}),
             {('tcp', 8006), ('udp', 21027)}),
            (lambda: atlas.tool('network_check_endpoints', {'network': 'lab'}), {('tcp', 22), ('tcp', 8006)})):
        _, calls = run(route)
        assert {(protocol, port) for _, protocol, port in calls} == expected
        assert len(calls) == 254 * len(expected)

    first, attempted = run(lambda: atlas.slash('check-endpoints lab --group ssh'),
                           SyntheticSockets(lambda address, port: 'filtered'))
    assert first['state_counts']['not_started'] > 0, first
    before = database.read_bytes()
    preview = atlas.cli(['preview-endpoints', first['batch_id']])
    assert database.read_bytes() == before
    assert preview['selected_ports'] == SSH and preview['progress']['total'] == 512, preview
    for key in ('batch_id', 'preview_batch_id', 'continue_batch_id'):
        assert 'error' in atlas.tool('network_check_endpoints', {key: first['batch_id'], 'group': 'smb'})
    assert database.read_bytes() == before
    second, remaining = run(lambda: atlas.slash('continue-endpoints ' + first['batch_id']))
    assert second['selected_ports'] == SSH and not remaining & attempted
    assert len(remaining | attempted) == 508
    assert {(protocol, port) for _, protocol, port in remaining | attempted} == {('tcp', 22), ('tcp', 2222)}
    (scratch / 'selection.json').write_text(json.dumps({
        'first': first['batch_id'], 'second': second['batch_id'],
        'page': atlas.tool('network_query', {'view': 'endpoints', 'batch_id': second['batch_id']}),
        'preview': atlas.cli(['preview-endpoints', second['batch_id']])}))


def main():
    root, mode = Path(sys.argv[1]), sys.argv[2]
    home, scratch = Path(os.environ['HERMES_HOME']), Path(os.environ['TMPDIR'])
    assert home.is_relative_to(scratch) and (scratch / 'synthetic-atlas-home').is_file()
    deny_network()
    atlas = NativeAtlas(root)
    if mode == 'collect':
        collect(atlas, scratch)
    else:
        data = json.loads((scratch / 'selection.json').read_text())
        query = {'view': 'endpoints', 'batch_id': data['second']}
        assert atlas.tool('network_query', query) == data['page']
        if mode == 'owner':
            assert atlas.slash('preview-endpoints ' + data['second']) == data['preview']
            for resumed in (atlas.cli(['resume-endpoints', data['first']]),
                            atlas.slash('continue-endpoints ' + data['first']),
                            atlas.tool('network_check_endpoints', {'batch_id': data['second']})):
                assert resumed['queryable'] and not resumed['collection_performed'], resumed
                assert resumed['selected_ports'] == SSH, resumed
        elif mode == 'reader':
            for key in ('preview_batch_id', 'continue_batch_id', 'batch_id'):
                assert 'error' in atlas.tool('network_check_endpoints', {key: data['first']})
            assert 'error' in atlas.slash('check-endpoints lab --group ssh')
        else:
            raise ValueError('unknown fixture mode')
    atlas.manager.unload()
    print(json.dumps({'mode': mode, 'native_dispatch': True, 'network_denied': True}))


if __name__ == '__main__':
    main()
