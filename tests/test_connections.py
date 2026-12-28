# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic "what connects to this device?" answers through the real tool and CLI paths."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
import importlib
import json
from unittest.mock import patch

from helpers import load_package
from test_core import AtlasFixture, NOW
import test_inspection

load_package()
config = importlib.import_module("atlas_test_plugin.config")
connections = importlib.import_module("atlas_test_plugin.connections")
core = importlib.import_module("atlas_test_plugin.core")
storage = importlib.import_module("atlas_test_plugin.storage")
tools = importlib.import_module("atlas_test_plugin.tools")

MAC_A, MAC_B = "00:11:22:33:44:0a", "00:11:22:33:44:0b"


class ConnectionTests(AtlasFixture):
    # Drive the real inspection and reconciliation producers. Naming their test class
    # in this module, or inheriting from it, would make pytest run its tests again.
    payloads = test_inspection.TopologyInspectionTests.payloads
    public_collect = test_inspection.TopologyInspectionTests.public_collect
    apply = test_inspection.TopologyInspectionTests.apply
    known_peer = test_inspection.TopologyInspectionTests.known_peer

    def setUp(self):
        super().setUp()
        self.clock = NOW + timedelta(hours=1)
        for module in (test_inspection.inspection, test_inspection.reconcile, test_inspection.query,
                       test_inspection.render):
            clock = patch.object(module, "utc_now", lambda: self.clock)
            clock.start()
            self.addCleanup(clock.stop)
        self.handlers = tools.Handlers(lambda: self.policy)
        self.peer_mac = "00:11:22:33:44:99"

    def create(self, name):
        return core.create_device(self.store, name, now=NOW)["device_id"]

    def link(self, source, target, kind, *, operator=True, now=NOW, **interfaces):
        self.update("relationship", {"target_device": target, "relationship_type": kind, **interfaces},
                    device=source, operator=operator, now=now)

    def read(self, params, *, policy=None):
        """Use the registered tool handler, proving no store change or transport."""
        before = list(self.store.connection.iterdump())
        with patch("subprocess.Popen") as spawn, patch("socket.socket") as socket:
            result = json.loads(tools.Handlers(lambda: policy or self.policy).query(params))
        spawn.assert_not_called()
        socket.assert_not_called()
        self.assertEqual(list(self.store.connection.iterdump()), before)
        return result

    def explore(self, device=None, *, policy=None, **page):
        result = self.read({"view": "connections", "device_id": device or self.device, **page}, policy=policy)
        self.assertNotIn("error", result)
        self.assertFalse(result["discovery_performed"])
        # Every listed code is explained once, and nothing else is.
        listed = result["connections"]
        self.assertEqual(set(result["meanings"]["uncertainty"]),
                         {code for item in listed for code in item["uncertainty"]})
        self.assertEqual(set(result["meanings"]["relationship_type"]), {item["relationship_type"] for item in listed})
        self.assertEqual(set(result["meanings"]["dependency_scope"]),
                         {item["dependency"]["scope"] for item in listed if item["dependency"]})
        return result

    def only(self, device=None, **options):
        item, = self.explore(device, **options)["connections"]
        return item

    def shape(self, result):
        return {item["peer"]["device_id"]: (item["relationship_type"], item["direction"],
                                            item["dependency"] and item["dependency"]["direction"])
                for item in result["connections"]}

    def test_directions_interfaces_addresses_and_dependencies_without_unrelated_links(self):
        host, guest, switch, stranger = [self.create(name) for name in ("Host", "Guest", "Switch", "Stranger")]
        nas = self.device
        port = core.add_interface(self.store, nas, "eth0", MAC_A, interface_type="ethernet", now=NOW)
        far = core.add_interface(self.store, switch, "port7", MAC_B, now=NOW)
        spare = core.add_interface(self.store, nas, "eth1", now=NOW)
        current = core.add_address(self.store, port, "192.0.2.10", 24, now=NOW)
        ended = core.add_address(self.store, port, "192.0.2.11", 24, now=NOW)
        core.end_address(self.store, ended, now=NOW + timedelta(seconds=1))
        self.link(nas, switch, "physical", source_interface=port, target_interface=far)
        self.link(nas, host, "hosted_on")
        self.link(guest, nas, "hosted_on", operator=False)
        self.link(switch, nas, "parent")
        # Links between peers, and beyond them, are not this device's connections.
        self.link(guest, switch, "physical")
        self.link(stranger, switch, "routes_via")
        self.link(host, stranger, "hosted_on")

        result = self.explore()
        self.assertEqual([(item["peer"]["device_id"], item["relationship_type"], item["direction"], item["dependency"])
                          for item in result["connections"]],
                         [(guest, "hosted_on", "incoming", {"scope": "hosting", "direction": "peer_depends_on_device"}),
                          (host, "hosted_on", "outgoing", {"scope": "hosting", "direction": "device_depends_on_peer"}),
                          (switch, "parent", "incoming", None), (switch, "physical", "outgoing", None)])
        self.assertNotIn(stranger, json.dumps(result))
        self.assertEqual(result["summary"], {
            "connection_count": 4, "incoming_count": 2, "outgoing_count": 2, "withdrawn_connection_count": 0,
            "interface_count": 2, "dependent_device_counts": {"hosting": 1, "configured_routing": 0},
            "depends_on_device_counts": {"hosting": 1, "configured_routing": 0}})
        self.assertEqual({item["interface_id"] for item in result["interfaces"]}, {port, spare})

        inferred, asserted, _, cable = result["connections"]
        self.assertEqual((inferred["basis"], inferred["uncertainty"]),
                         ("inference", ["inferred", "interface_not_recorded"]))
        self.assertEqual(inferred["evidence"][0]["explanation"], "synthetic inference explanation")
        self.assertEqual((asserted["basis"], asserted["uncertainty"]),
                         ("operator_assertion", ["interface_not_recorded"]))
        self.assertIsNone(asserted["interface"])
        self.assertEqual((cable["interface"]["interface_id"], cable["peer_interface"]["interface_id"],
                          cable["uncertainty"]), (port, far, []))
        self.assertEqual(cable["interface"]["fields"]["name"]["value"], "eth0")
        self.assertEqual(cable["interface"]["ended_address_count"], 1)
        address, = cable["interface"]["addresses"]
        self.assertEqual((address["assignment_id"], address["address"], address["source"], address["confidence"],
                          address["first_seen"], address["ownership_conflict"]),
                         (current, "192.0.2.10", "user", "user_supplied", storage.timestamp(NOW), False))
        fact, = cable["evidence"]
        stored = self.store.connection.execute("SELECT * FROM observations WHERE id=?", (fact["id"],)).fetchone()
        self.assertEqual((stored["entity_id"], stored["source"], stored["observed_at"]),
                         (cable["relationship_id"], fact["source"], fact["observed_at"]))

        # The other end reports the same link the other way round.
        self.assertEqual(self.shape(self.explore(host))[nas], ("hosted_on", "incoming", "peer_depends_on_device"))
        self.assertEqual(self.shape(self.explore(guest))[nas], ("hosted_on", "outgoing", "device_depends_on_peer"))
        code, shown = self.cli(["query", "--query-json", json.dumps({"view": "connections", "device_id": nas})])
        self.assertEqual((code, shown), (0, result))

    def test_isolated_device_is_missing_knowledge_even_with_shared_subnet_and_replies(self):
        other = self.create("Neighbour")
        for device, mac, address in ((self.device, MAC_A, "192.0.2.1"), (other, MAC_B, "192.0.2.2")):
            interface = core.add_interface(self.store, device, "eth0", mac, now=NOW)
            core.add_address(self.store, interface, address, 24, now=NOW)
            core.record_direct_fact(self.store, "device", device, "hostname", "seen-" + mac[-2:], "ssh:lab-router",
                                    "ssh_response", now=NOW)
        result = self.explore()
        self.assertEqual((result["connections"], result["device"]["status"]), ([], "observed"))
        self.assertEqual(result["summary"]["dependent_device_counts"], {"hosting": 0, "configured_routing": 0})
        self.assertIn("not proof", result["completeness"])
        self.assertNotIn(other, json.dumps(result))

    def test_unknown_devices_names_and_foreign_filters_are_refused(self):
        self.create("Synthetic router")
        for params in ({}, {"name": "Synthetic router"}, {"address": "192.0.2.1"}):
            with self.subTest(params=params):
                refused = self.read({"view": "connections", **params})
                self.assertTrue(refused["error"].startswith("device_id: connections view requires"))
                self.assertNotIn("Synthetic", refused["error"])
        # The suggested lookup really lists every namesake.
        self.assertEqual(len(self.read({"name": "Synthetic router"})["devices"]), 2)
        self.assertEqual(self.read({"view": "connections", "device_id": "missing"})["error"],
                         "device_id: select an existing atlas entity")
        for extra in ({"name": "x"}, {"relationship": "physical"}, {"related_to": "x"}, {"batch_id": "x"}):
            with self.subTest(extra=extra):
                self.assertTrue(self.read({"view": "connections", "device_id": self.device, **extra})["error"]
                                .startswith("view: "))
        for extra in ({"device_id": "x' OR 1=1"}, {"limit": 0}, {"limit": True}, {"offset": -1}):
            with self.subTest(extra=extra):
                self.assertIn("error", self.read({"view": "connections", "device_id": self.device, **extra}))
        code, refused = self.cli(["query", "--query-json", '{"view":"connections","device_id":"missing"}'])
        self.assertEqual((code, refused["applied"]), (2, False))
        empty = config.validate_policy({}, self.home / "empty")
        self.assertIn("error", self.read({"view": "connections", "device_id": self.device}, policy=empty))
        self.assertFalse(empty.database.exists())

    def test_duplicate_labels_and_conflicts_are_marked_not_merged(self):
        # A name equal to another device's hostname is as confusing as two equal names.
        first, second, third, plain = [self.create(name) for name in ("nas", "nas", "Backup", "Plain")]
        self.update("hostname", "store", device=third)
        self.update("hostname", "store", device=self.create("Unconnected"))
        for source, value in (("ssh:lab-router", "one"), ("local_passive", "two")):
            core.record_direct_fact(self.store, "device", plain, "hostname", value, source, "ssh_response", now=NOW)
        for peer in (first, second, third, plain):
            self.link(peer, self.device, "hosted_on")
        result = self.explore()
        found = {item["peer"]["device_id"]: item for item in result["connections"]}
        self.assertEqual(set(found), {first, second, third, plain})
        self.assertFalse(result["device"]["label_shared"])
        for peer in (first, second, third):
            self.assertIn("peer_label_shared", found[peer]["uncertainty"])
        self.assertEqual(found[plain]["uncertainty"], ["interface_not_recorded", "peer_label_conflict"])
        hostname = found[plain]["peer"]["fields"]["hostname"]
        self.assertIsNone(hostname["value"])
        self.assertEqual({entry["value"] for entry in hostname["evidence"]}, {"one", "two"})
        self.assertTrue(self.explore(first)["device"]["label_shared"])

    def test_ambiguous_hosting_interfaces_addresses_and_retirement(self):
        guest, other = self.create("Guest"), self.create("Other host")
        near = core.add_interface(self.store, self.device, "br0", MAC_A, now=NOW)
        far = core.add_interface(self.store, guest, "eth0", "02:11:22:33:44:55", now=NOW)
        elsewhere = core.add_interface(self.store, other, "eth0", MAC_A, now=NOW)
        for interface in (near, elsewhere):
            core.add_address(self.store, interface, "192.0.2.10", 24, now=NOW)
        self.link(guest, self.device, "hosted_on", source_interface=far, target_interface=near)
        self.assertEqual(self.only()["uncertainty"], ["interface_identity_uncertain", "address_ownership_conflict"])
        self.link(guest, other, "hosted_on")
        self.link(self.device, guest, "hosted_on")
        self.update("retired", True, device=guest)
        result = self.explore()
        self.assertEqual({item["direction"] for item in result["connections"]}, {"incoming", "outgoing"})
        incoming = result["connections"][0]
        self.assertEqual((incoming["direction"], incoming["uncertainty"]), ("incoming", [
            "several_hosts_recorded", "mutual_hosting_recorded", "interface_identity_uncertain",
            "address_ownership_conflict", "peer_retired"]))
        # The doubt is reported without pulling the other host's link into this answer.
        self.assertNotIn(other, json.dumps(result))

    def test_collected_next_hop_is_a_logical_inference_then_withdraws(self):
        foreign, router = self.known_peer()
        _, applied = self.apply()
        host, = applied["new"]
        item = self.only(router)
        self.assertEqual((item["peer"]["device_id"], item["relationship_type"], item["direction"], item["basis"]),
                         (host, "routes_via", "incoming", "inference"))
        self.assertEqual(item["dependency"], {"scope": "configured_routing", "direction": "peer_depends_on_device"})
        # Both synthetic hosts report the same hostname.
        self.assertEqual(item["uncertainty"], ["inferred", "peer_label_shared"])
        names = [item[side]["fields"]["name"]["value"] for side in ("interface", "peer_interface")]
        self.assertEqual(names, ["gateway0", "fixture0"])
        self.assertEqual({entry["address"] for entry in item["interface"]["addresses"]}, {"198.51.100.254"})
        fact, = item["evidence"]
        self.assertEqual((fact["evidence_kind"], fact["currently_supported"], fact["route_evidence_count"]),
                         ("configured_route", True, 1))
        routes = self.read({**fact["evidence_query"]})["observations"]
        self.assertIn(item["relationship_id"], {row["resolution"].get("relationship_id") for row in routes})
        meaning = self.explore(router)["meanings"]["relationship_type"]["routes_via"]
        self.assertIn("Not a physical link", meaning)
        # A profile sharing the store reads the same knowledge without grants or foreign paths.
        shared = replace(foreign, ssh_enabled=False, networks=())
        self.assertEqual(self.explore(router, policy=shared), self.explore(router))
        self.assertNotIn(str(self.home), json.dumps(self.explore(router)))

        # A repeated inspection replaces the link; it does not count as a lost one.
        _, again = self.apply()
        result = self.explore(router)
        self.assertEqual([entry["relationship_id"] for entry in result["connections"]], again["relationships"])
        self.assertEqual(result["summary"]["withdrawn_connection_count"], 0)
        # A model assertion on the same endpoints survives a failed inspection, visibly without route support.
        edge = self.store.connection.execute("SELECT * FROM relations WHERE id=?", again["relationships"]).fetchone()
        self.public_collect({})
        result = self.explore(router)
        self.assertEqual((result["connections"], result["summary"]["withdrawn_connection_count"],
                          result["summary"]["dependent_device_counts"]["configured_routing"]), ([], 1, 0))
        history = self.read(result["history_query"])["observations"]
        self.assertIn(edge["observation_id"], {row["id"] for row in history})
        self.link(host, router, "routes_via", operator=False, now=self.clock,
                  source_interface=edge["source_interface"], target_interface=edge["target_interface"])
        item = self.only(router)
        self.assertEqual(item["uncertainty"], ["inferred", "route_support_withdrawn", "peer_label_shared"])
        self.assertEqual({entry["evidence_kind"]: entry.get("currently_supported") for entry in item["evidence"]},
                         {"configured_route": False, "none": None})

    def route_ends(self, host, router):
        return {side: next(item["interface_id"] for item in self.explore(device)["interfaces"]
                           if item["fields"]["name"]["value"] == name)
                for side, device, name in (("source_interface", host, "fixture0"),
                                           ("target_interface", router, "gateway0"))}

    def observe_link(self, relation, source, target, kind, **interfaces):
        """No collector records this, but the store accepts qualified direct evidence of a link."""
        with self.store.transaction():
            core.append_fact(self.store, "relationship", relation, "relationship",
                             {"target_device": target, "relationship_type": kind, **interfaces}, "synthetic",
                             "observed", storage.timestamp(self.clock), qualified=True, evidence_kind="ssh_response")

    def check_route_withdrawal(self, basis, record, doubts=()):
        """Add evidence to a collected link, then renew, lose and regain its route support."""
        foreign, router = self.known_peer()
        _, applied = self.apply()
        host, = applied["new"]
        relation, = applied["relationships"]
        record(relation, host, router, self.route_ends(host, router))
        kept = self.only(router)
        self.assertEqual((kept["relationship_id"], kept["basis"], kept["uncertainty"]),
                         (relation, basis, [*doubts, "peer_label_shared"]))

        # A newer inspection supports the same endpoints with its own link: nothing is withdrawn.
        self.apply()
        renewed = self.explore(router)["connections"]
        self.assertEqual(len(renewed), 2)
        for item in renewed:
            self.assertNotIn("route_support_withdrawn", item["uncertainty"])

        self.public_collect({})
        result = self.explore(router)
        item, = result["connections"]
        self.assertEqual(item["uncertainty"], [*doubts, "route_support_withdrawn", "peer_label_shared"])
        self.assertEqual({key: item[key] for key in ("relationship_id", "basis", "dependency", "direction")},
                         {key: kept[key] for key in ("relationship_id", "basis", "dependency", "direction")})
        self.assertEqual([entry["id"] for entry in item["evidence"]], [entry["id"] for entry in kept["evidence"]])
        self.assertEqual((result["summary"]["connection_count"], result["summary"]["withdrawn_connection_count"]),
                         (1, 0))
        shared = replace(foreign, ssh_enabled=False, networks=())
        self.assertEqual(self.explore(router, policy=shared), result)
        self.assertNotIn(str(self.home), json.dumps(result))

        self.apply()
        for item in self.explore(router)["connections"]:
            self.assertNotIn("route_support_withdrawn", item["uncertainty"])
        return kept

    def test_operator_assertion_does_not_hide_withdrawn_routes(self):
        kept = self.check_route_withdrawal("operator_assertion", lambda relation, host, router, ends: self.link(
            host, router, "routes_via", now=self.clock, **ends))
        self.assertEqual([entry["confidence"] for entry in kept["evidence"]], ["user_supplied"])

    def test_direct_observation_does_not_hide_withdrawn_routes(self):
        kept = self.check_route_withdrawal("direct_observation", lambda relation, host, router, ends:
                                           self.observe_link(relation, host, router, "routes_via", **ends))
        self.assertEqual([entry["confidence"] for entry in kept["evidence"]], ["observed"])

    def test_inference_shows_withdrawn_routes_only_without_newer_support(self):
        kept = self.check_route_withdrawal("inference", lambda relation, host, router, ends: self.link(
            host, router, "routes_via", operator=False, now=self.clock, **ends), ["inferred"])
        self.assertEqual({entry["evidence_kind"] for entry in kept["evidence"]}, {"configured_route", "none"})

    def test_assertion_before_collection_is_withdrawn_only_after_routes_existed(self):
        _, router = self.known_peer()
        payloads = self.payloads()
        payloads["ip -j route"] = b"[]"
        _, applied = self.apply(payloads)
        host, = applied["new"]
        self.link(host, router, "routes_via", now=self.clock, **self.route_ends(host, router))
        # Without interfaces this is another link, which no route ever supported.
        self.link(host, router, "routes_via", now=self.clock)

        def flagged():
            return {item["relationship_id"]: "route_support_withdrawn" in item["uncertainty"]
                    for item in self.explore(router)["connections"]}
        exact, vague = [item["relationship_id"] for item in sorted(
            self.explore(router)["connections"], key=lambda item: item["interface"] is None)]
        self.assertEqual(flagged(), {exact: False, vague: False})
        self.public_collect({})
        self.assertEqual(flagged(), {exact: False, vague: False})
        _, applied = self.apply()
        collected, = applied["relationships"]
        self.assertEqual(flagged(), {exact: False, vague: False, collected: False})
        # The collected link disappears; the older assertion of the same endpoints says why.
        self.public_collect({})
        self.assertEqual(flagged(), {exact: True, vague: False})
        # Routes dated after this read are unknown yet, not lost.
        self.clock -= timedelta(minutes=30)
        self.assertEqual(flagged(), {exact: False, vague: False})

    def test_old_and_future_evidence_is_marked(self):
        peer = self.create("Peer")
        self.link(peer, self.device, "hosted_on", now=NOW)
        self.clock = NOW + timedelta(days=self.policy.stale_after_days + 1)
        self.assertEqual(self.only()["uncertainty"], ["stale_evidence", "interface_not_recorded"])
        self.clock = NOW - timedelta(days=1)
        item = self.only()
        self.assertEqual((item["basis"], item["uncertainty"]), ("none", ["future_evidence", "interface_not_recorded"]))

    def test_large_cyclic_graph_is_paged_completely_and_bounded(self):
        ring = [self.device, *(self.create(f"Ring {number}") for number in range(259))]
        for position, device in enumerate(ring):
            self.link(device, ring[(position + 1) % len(ring)], "routes_via")
        # Beyond one page: a hub whose device query refuses, inside a cycle of 260 devices.
        for device in ring[2:140]:
            self.link(device, self.device, "hosted_on")
        self.assertIn("error", self.read({"device_id": self.device}))
        seen, offset, result = [], 0, {"has_more": True}
        while result["has_more"]:
            result = self.explore(limit=50, offset=offset)
            self.assertLessEqual(len(result["connections"]), 50)
            self.assertLess(len(json.dumps(result)), 100_000)
            seen += [item["relationship_id"] for item in result["connections"]]
            offset += 50
        incident = {row[0] for row in self.store.connection.execute(
            "SELECT id FROM relations WHERE source_device=? OR target_device=?", (self.device, self.device))}
        self.assertEqual((len(seen), set(seen)), (len(incident), incident))
        self.assertEqual(result["summary"]["connection_count"], 140)
        self.assertEqual(result["summary"]["dependent_device_counts"], {"hosting": 138, "configured_routing": 1})
        self.assertEqual(self.shape(self.explore(ring[200])), {
            ring[199]: ("routes_via", "incoming", "peer_depends_on_device"),
            ring[201]: ("routes_via", "outgoing", "device_depends_on_peer")})
        for limits, message in (({"observations": 139}, "device_id: this device has more recorded connections"),
                                ({"output_bytes": 2048}, "atlas state or bounds")):
            small = replace(self.policy, limits=replace(self.policy.limits, **limits))
            with self.subTest(limits=limits):
                refused = self.read({"view": "connections", "device_id": self.device}, policy=small)
                self.assertTrue(refused["error"].startswith(message), refused)
        # An unrelated peer's volume does not consume another device's bound.
        small = replace(self.policy, limits=replace(self.policy.limits, observations=139))
        self.assertEqual(len(self.explore(ring[200], policy=small)["connections"]), 2)

    def test_interfaces_page_and_oversized_address_lists_refuse(self):
        for number in range(3):
            core.add_interface(self.store, self.device, f"eth{number}", now=NOW)
        pages = [self.explore(limit=2, offset=offset) for offset in (0, 2)]
        self.assertEqual([len(page["interfaces"]) for page in pages], [2, 1])
        self.assertEqual([page["has_more"] for page in pages], [True, False])
        self.assertEqual(len({item["interface_id"] for page in pages for item in page["interfaces"]}), 3)
        interface = pages[0]["interfaces"][0]["interface_id"]
        for number in range(3):
            core.add_address(self.store, interface, f"192.0.2.{number + 1}", 24, now=NOW)
        for count, refused in ((3, False), (2, True)):
            small = replace(self.policy, limits=replace(self.policy.limits, result_count=count))
            answer = self.read({"view": "connections", "device_id": self.device}, policy=small)
            self.assertEqual("error" in answer, refused)
