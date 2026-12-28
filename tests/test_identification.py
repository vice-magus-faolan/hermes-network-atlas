# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic "which device could this be?" answers through the real tool and CLI paths."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
import importlib
import json
import time
from unittest.mock import patch

from helpers import load_package
from test_core import AtlasFixture, NOW

load_package()
batches = importlib.import_module("atlas_test_plugin.batches")
config = importlib.import_module("atlas_test_plugin.config")
core = importlib.import_module("atlas_test_plugin.core")
discovery = importlib.import_module("atlas_test_plugin.discovery")
discovery_parse = importlib.import_module("atlas_test_plugin.discovery_parse")
identification = importlib.import_module("atlas_test_plugin.identification")
reconcile = importlib.import_module("atlas_test_plugin.reconcile")
ssh_identity = importlib.import_module("atlas_test_plugin.ssh_identity")
storage = importlib.import_module("atlas_test_plugin.storage")
tools = importlib.import_module("atlas_test_plugin.tools")
updates = importlib.import_module("atlas_test_plugin.updates")

MAC_A, MAC_B, MAC_C = ("00:11:22:33:44:0a", "00:11:22:33:44:0b", "00:11:22:33:44:0c")
MAC_D, MAC_E = "00:11:22:33:44:0d", "00:11:22:33:44:0e"
PRIVATE_MAC = "02:11:22:33:44:0d"
IP_A, IP_B = "192.0.2.10", "192.0.2.20"
ALIAS = "lab-router"


def day(number):
    return NOW + timedelta(days=number)


class IdentificationTests(AtlasFixture):
    def ping(self, number, mac, address, *, apply=False, policy=None, network="lab"):
        """Store one synthetic reply; a None MAC is an address-only response."""
        policy, at = policy or self.policy, storage.timestamp(day(number))
        anchor = batches.Anchor("mac", mac) if mac else batches.Anchor("unresolved", "ip_only")
        found = batches.Observation("address", anchor, "assignment", (("address", address), ("prefix_length", 32)), at)
        probe = batches.Probe("ping_0", "success", at, at, "exact_network", "192.0.2.0/24", "ping_response",
                              observations=(found,))
        with storage.Store(policy, writable=True) as store:
            batch = batches.store_batch(store, "ping", network, at, at, "complete", (probe,))
        if apply:
            self.apply(batch, number, policy=policy)
        return batch

    def names(self, number, *interfaces, mac=MAC_A):
        """Store one local collection naming each interface with the same MAC."""
        at = storage.timestamp(day(number))
        found = tuple(batches.Observation("interface", batches.Anchor("mac", mac), "name", name, at)
                      for name in interfaces)
        return batches.store_batch(self.store, "local_passive", "lab", at, at, "complete", (batches.Probe(
            "interfaces", "success", at, at, "local_host", "192.0.2.0/24", "local_interface", observations=found),))

    def local(self, number, *macs):
        """Store one local collection of this host with a differently named interface per MAC."""
        at = storage.timestamp(day(number))
        found = tuple(batches.Observation("interface", batches.Anchor("mac", mac), "name", f"eth{index}", at)
                      for index, mac in enumerate(macs))
        return batches.store_batch(self.store, "local_passive", "lab", at, at, "complete", (batches.Probe(
            "interfaces", "success", at, at, "local_host", "192.0.2.0/24", "local_interface", observations=found),))

    def ssh(self, number, *, hostname=None, mac=None, reports_alias=True):
        """Store one synthetic inspection of the authorized alias."""
        at, anchor = storage.timestamp(day(number)), batches.Anchor("alias", ALIAS, str(self.home))
        found = [batches.Observation("device", anchor, "ssh_alias", ALIAS, at)] if reports_alias else []
        if hostname:
            found.append(batches.Observation("device", anchor, "hostname", hostname, at))
        if mac:
            found.append(batches.Observation("interface", batches.Anchor("mac", mac), "name", "eth0", at))
        return batches.store_batch(self.store, "ssh", ALIAS, at, at, "complete", (batches.Probe(
            "ssh_inventory", "success", at, at, "exact_target", ALIAS, "ssh_response", observations=tuple(found)),))

    def apply(self, batch, number, *, policy=None):
        return reconcile.reconcile(policy or self.policy, {"batch_id": batch}, now=day(number))

    def known(self, name, *, mac=None, address=None, number=0, private_mac=None):
        """Record a device, then see its address on the lab network; return device and assignment IDs."""
        device = core.create_device(self.store, name, now=day(number))["device_id"]
        interface = core.add_interface(self.store, device, "eth0", mac, now=day(number))
        if private_mac:
            core.add_interface(self.store, device, "wifi", private_mac, now=day(number))
        if not address:
            return device, None
        self.ping(number, mac, address, apply=True)
        return device, self.store.connection.execute(
            "SELECT id FROM addresses WHERE interface_id=? AND address=?", (interface, address)).fetchone()[0]

    def second_profile(self):
        """Another profile sharing this store, with a same-named network and the same private range."""
        return config.validate_policy(
            {**self.raw, "store": {"shared_sqlite_path": str(self.policy.database)}}, self.home / "second")

    def limited(self, count):
        return replace(self.policy, limits=replace(self.policy.limits, result_count=count))

    def stored(self, evidence_id):
        return self.store.connection.execute("SELECT * FROM observations WHERE id=?", (evidence_id,)).fetchone()

    def check_citations(self, contradictions):
        """Every contradiction traces to stored records of the devices it names; retirement has none."""
        for entry in contradictions:
            cited = {record["device_id"] for record in entry["evidence"]}
            if entry["reason"] == "device_retired":
                self.assertEqual(entry["evidence"], [])
                continue
            self.assertTrue(cited)
            self.assertEqual(sorted(cited), entry.get("device_ids", sorted(cited)))
            for record in entry["evidence"]:
                row = self.stored(record["evidence_id"])
                self.assertEqual((row["batch_id"], row["observed_at"]), (record["batch_id"], record["observed_at"]))

    def owner(self, mac):
        return self.store.connection.execute(
            "SELECT device_id FROM interfaces WHERE mac_address=?", (mac,)).fetchone()[0]

    def original(self, batch, field="assignment"):
        return self.store.connection.execute(
            "SELECT id FROM observations WHERE batch_id=? AND entity_id IS NULL AND field=? ORDER BY id",
            (batch, field)).fetchone()[0]

    def read(self, params, *, policy=None):
        """Use the registered tool handler, proving no store change or transport."""
        before = list(self.store.connection.iterdump())
        with patch("subprocess.Popen") as spawn, patch("socket.socket") as socket:
            result = json.loads(tools.Handlers(lambda: policy or self.policy).query({"view": "unresolved", **params}))
        spawn.assert_not_called()
        socket.assert_not_called()
        self.assertEqual(list(self.store.connection.iterdump()), before)
        return result

    def explain(self, batch, field="assignment", **options):
        """Return the answer after checking that the historical item itself is unchanged."""
        evidence_id = self.original(batch, field)
        result = self.read({"evidence_id": evidence_id}, **options)
        listed = {row["id"]: row for row in self.read({"batch_id": batch}, **options)["evidence"]}
        self.assertEqual(result["evidence"], [listed[evidence_id]])
        answer = result["identification"]
        for entry in answer["candidates"] or [answer["established"] or {"contradictions": []}]:
            self.check_citations(entry["contradictions"])
        if answer["status"] != "established":
            self.assertIsNone(answer["established"])
            self.assertFalse(any(entry["established"] for entry in answer["candidates"]))
            self.assertIn("leave_unresolved", self.actions(answer))
            self.assertTrue(answer["missing"])
        # A saved inspection target or network name could select something else later, so
        # advice only names stored records, and every suggested lookup answers now.
        for entry in answer["next_actions"]:
            self.assertIn(entry.get("tool"), {None, "network_query", "network_reconcile"})
            self.assertLessEqual(set(entry.get("parameters", {})), {"device_id", "address", "batch_id"})
            if entry.get("tool") == "network_query":
                self.assertTrue(self.read({"view": "devices", **entry["parameters"]}, **options).get("devices"))
        return answer

    def actions(self, answer):
        return [entry["action"] for entry in answer["next_actions"]]

    def needs(self, answer):
        return [entry["need"] for entry in answer["missing"]]

    def judged(self, answer):
        """Condense candidates to device: (assessment, support signals, contradiction reasons)."""
        return {entry["device_id"]: (entry["assessment"], [item["signal"] for item in entry["supports"]],
                                     [item["reason"] for item in entry["contradictions"]])
                for entry in answer["candidates"]}

    def test_corroborated_match_then_separate_reconciliation_keeps_provenance(self):
        baseline = self.ping(0, MAC_A, IP_A, apply=True)
        device = self.owner(MAC_A)
        batch = self.ping(5, MAC_A, IP_A)
        # The existing view reports only an address coincidence and a pending state.
        listed = self.read({"batch_id": batch})
        self.assertNotIn("identification", listed)
        self.assertEqual((listed["evidence"][0]["identity_state"], listed["evidence"][0]["identity_reason"],
                          listed["evidence"][0]["current_address_candidate_device_ids"]),
                         ("never_reconciled", None, [device]))

        answer = self.explain(batch)
        self.assertEqual(answer["status"], "supported_candidate")
        self.assertIn("nothing is linked", answer["meaning"])
        self.assertEqual(self.judged(answer), {device: ("meets_identity_rule", ["universal_mac", "address"], [])})
        for support in answer["candidates"][0]["supports"]:
            row = self.store.connection.execute(
                "SELECT * FROM observations WHERE id=?", (support["evidence"]["evidence_id"],)).fetchone()
            self.assertEqual((row["batch_id"], support["evidence"]["batch_id"]), (baseline, baseline))
            self.assertEqual(support["evidence"]["observed_at"], storage.timestamp(day(0)))
        self.assertEqual(answer["candidates"][0]["supports"][1]["timing"], "last_recorded_before_observation")
        self.assertEqual(self.needs(answer), ["reconciliation"])
        self.assertEqual(self.actions(answer), ["reconcile_batch", "leave_unresolved"])
        code, shown = self.cli(["query", "--query-json", json.dumps(
            {"view": "unresolved", "evidence_id": self.original(batch)})])
        self.assertEqual((code, shown["identification"]), (0, answer))

        # Only the separate, existing write path establishes the link.
        action = answer["next_actions"][0]
        self.assertEqual((action["tool"], action["parameters"]), ("network_reconcile", {"batch_id": batch}))
        applied = json.loads(tools.Handlers(lambda: self.policy).reconcile(action["parameters"]))
        answer = self.explain(batch)
        self.assertEqual((answer["status"], answer["candidates"], self.actions(answer)),
                         ("established", [], ["read_device"]))
        self.assertEqual((answer["established"]["device_id"], answer["established"]["application"]["id"],
                          answer["established"]["contradictions"]), (device, applied["id"], []))

    def test_later_resolution_leaves_the_original_outcome_and_shows_current_conflicts(self):
        first = self.names(0, "eth0", "br0")
        self.apply(first, 0)
        answer = self.explain(first, "name")
        self.assertEqual((answer["status"], self.needs(answer), self.actions(answer)),
                         ("no_candidate", ["unique_interface"], ["leave_unresolved"]))
        saved = self.read({"batch_id": first})["evidence"][0]

        later = self.names(1, "eth0")
        device = self.apply(later, 1)["new"][0]
        answer = self.explain(first, "name")
        self.assertEqual((answer["established"]["device_id"], answer["established"]["identity_state"],
                          answer["established"]["application"]["batch_id"], answer["established"]["contradictions"]),
                         (device, "subsequently_resolved", later, []))
        item = self.read({"evidence_id": saved["id"]})["evidence"][0]
        for key in ("value", "observed_at", "batch", "probe", "application", "identity_reason"):
            self.assertEqual(item[key], saved[key])
        self.assertEqual((item["identity_reason"], item["resolved_device_ids"]), ("no_unique_stable_interface", []))

        # A collision recorded afterwards is current state, not a rewrite of the saved link.
        other, _ = self.known("Synthetic clone", mac=MAC_A, number=2)
        answer = self.explain(first, "name")
        self.assertEqual((answer["status"], answer["established"]["device_id"]), ("established", device))
        self.assertEqual([(entry["reason"], entry["device_ids"]) for entry in answer["established"]["contradictions"]],
                         [("universal_mac_on_other_device", [other])])

    def test_conflicting_candidates_stay_uncertain(self):
        first, _ = self.known("First", mac=MAC_A, address=IP_A)
        second, _ = self.known("Second", mac=MAC_B, address=IP_A)
        reply = self.ping(5, None, IP_A, apply=True)
        answer = self.explain(reply)
        self.assertEqual(answer["status"], "no_safe_match")
        self.assertEqual(self.judged(answer), dict.fromkeys(
            (first, second), ("contradicted", ["address"], ["address_on_other_device"])))
        self.assertEqual(self.actions(answer),
                         ["leave_unresolved", "review_address_assignments"])
        self.assertEqual({entry["current"]["name"] for entry in answer["candidates"]}, {"First", "Second"})

        third, _ = self.known("Third", mac=MAC_A)
        answer = self.explain(self.ping(6, MAC_A, IP_B, apply=True))
        self.assertEqual((answer["status"], self.needs(answer)), ("no_safe_match", ["unique_interface"]))
        self.assertEqual(self.judged(answer), dict.fromkeys(
            (first, third), ("contradicted", ["universal_mac"], ["universal_mac_on_other_device"])))

    def test_reused_address_separates_former_and_current_holders(self):
        former, assignment = self.known("Former", mac=MAC_A, address=IP_A)
        before = self.ping(1, None, IP_A, apply=True)
        core.end_address(self.store, assignment, now=day(2))
        current, _ = self.known("Current", mac=MAC_B, address=IP_A, number=3)
        after = self.ping(4, None, IP_A, apply=True)

        answer = self.explain(after)
        self.assertEqual(answer["status"], "no_safe_match")
        self.assertEqual(self.judged(answer), {
            current: ("weak", ["address"], []),
            former: ("contradicted", [], ["address_on_other_device", "address_ended_before_observation"])})
        self.assertEqual([entry["current"]["holds_observed_address"] for entry in answer["candidates"]], [True, False])
        self.assertEqual(answer["candidates"][1]["contradictions"][1]["ended_at"], storage.timestamp(day(2)))

        # The older reply is not handed to today's holder.
        answer = self.explain(before)
        self.assertEqual(answer["status"], "no_safe_match")
        timing = {entry["device_id"]: (entry["supports"][0]["timing"], entry["current"]["holds_observed_address"])
                  for entry in answer["candidates"]}
        self.assertEqual(timing, {former: ("last_recorded_before_observation", False),
                                  current: ("first_recorded_after_observation", True)})

        # A newcomer's own MAC counts against the holder instead of joining it.
        answer = self.explain(self.ping(5, MAC_C, IP_A))
        self.assertEqual(self.judged(answer)[current], ("contradicted", ["address"], ["different_mac"]))
        self.assertIn("new device", answer["next_actions"][0]["why"])

    def test_weak_identifiers_never_single_out_a_device(self):
        by_address, _ = self.known("Address only", mac=MAC_A, address=IP_A)
        answer = self.explain(self.ping(1, None, IP_A))
        self.assertEqual((answer["status"], self.judged(answer)),
                         ("no_safe_match", {by_address: ("weak", ["address"], [])}))
        self.assertEqual((self.needs(answer), self.actions(answer)),
                         (["universal_mac"], ["leave_unresolved"]))

        by_mac, _ = self.known("Private MAC only", mac=PRIVATE_MAC)
        answer = self.explain(self.ping(1, PRIVATE_MAC, IP_B))
        self.assertEqual((answer["status"], self.judged(answer), self.actions(answer)),
                         ("no_safe_match", {by_mac: ("weak", ["unstable_mac"], [])}, ["leave_unresolved"]))

        self.update("hostname", "shared-name", now=day(0))
        # A model's inferred hostname is itself a guess and supports nothing.
        self.update("hostname", "shared-name", operator=False, device=by_mac, now=day(0))
        answer = self.explain(self.ssh(1, hostname="shared-name"), "hostname")
        self.assertEqual((answer["status"], self.judged(answer)),
                         ("no_safe_match", {self.device: ("weak", ["hostname"], [])}))
        # Applying it now would duplicate the host if the guess is right, so that is not the first choice.
        self.assertEqual(self.actions(answer), ["leave_unresolved", "reconcile_batch"])
        self.assertIn("first associate the SSH alias", answer["next_actions"][1]["why"])

    def test_agreeing_weak_identifiers_are_supported_but_reconciliation_still_refuses(self):
        device, _ = self.known("Phone", mac=MAC_A, address=IP_A, private_mac=PRIVATE_MAC)
        batch = self.ping(1, PRIVATE_MAC, IP_A)
        answer = self.explain(batch)
        self.assertEqual((answer["status"], self.judged(answer)),
                         ("supported_candidate", {device: ("corroborated", ["unstable_mac", "address"], [])}))
        self.assertEqual((self.needs(answer), self.actions(answer)), (["universal_mac"], ["leave_unresolved"]))
        self.assertEqual(self.apply(batch, 1)["unresolved_total_count"], 1)
        self.assertEqual(self.explain(batch)["candidates"], answer["candidates"])

    def test_no_stored_match_is_not_a_new_device_claim(self):
        answer = self.explain(self.ping(1, None, IP_B, apply=True))
        self.assertEqual((answer["status"], answer["candidates"]), ("no_candidate", []))
        self.assertIn("does not prove", answer["meaning"])
        self.assertEqual(self.actions(answer), ["leave_unresolved"])

    def test_inspection_alias_conflicts_and_retirement(self):
        self.update("ssh_alias", ALIAS, now=day(0))
        other, _ = self.known("Other", mac=MAC_A)
        # The alias names one device and the MAC another.
        answer = self.explain(self.ssh(1, mac=MAC_A), "name")
        self.assertEqual((answer["status"], self.needs(answer)), ("no_safe_match", ["consistent_identity"]))
        self.assertEqual(self.judged(answer), {
            self.device: ("contradicted", ["ssh_alias"], ["universal_mac_on_other_device"]),
            other: ("contradicted", ["universal_mac"], ["ssh_alias_on_other_device"])})
        review, = [entry for entry in answer["next_actions"] if entry["action"] == "review_inspection_access"]
        self.assertEqual((review["tool"], review["parameters"], review["effect"]),
                         ("network_query", {"device_id": self.device}, "read_only"))

        self.update("ssh_alias", ALIAS, device=other, now=day(2))
        self.update("hostname", "alpha", now=day(2))
        self.update("hostname", "beta", device=other, now=day(2))
        self.update("retired", True, device=other, now=day(2))
        answer = self.explain(self.ssh(3, hostname="alpha"), "hostname")
        self.assertEqual((answer["status"], self.needs(answer)), ("no_safe_match", ["unique_ssh_alias"]))
        self.assertEqual(self.judged(answer), {
            self.device: ("contradicted", ["ssh_alias", "hostname"], ["ssh_alias_on_other_device"]),
            other: ("contradicted", ["ssh_alias"],
                    ["ssh_alias_on_other_device", "different_hostname", "device_retired"])})
        self.assertNotIn("reconcile_batch", self.actions(answer))

    def test_rule_prediction_matches_what_reconciliation_then_does(self):
        self.update("ssh_alias", ALIAS, now=day(0))
        self.known("Unique", mac=MAC_A, address=IP_A)
        for name in ("Clone one", "Clone two"):
            self.known(name, mac=MAC_B)
        self.known("Phone", mac=MAC_D, address=IP_B, private_mac=PRIVATE_MAC)
        cases = ((self.ping(1, MAC_A, IP_B), "assignment"), (self.ping(1, MAC_B, IP_A), "assignment"),
                 (self.ping(1, PRIVATE_MAC, IP_B), "assignment"), (self.ping(1, None, IP_A), "assignment"),
                 (self.names(1, "eth0", "br0"), "name"), (self.names(1, "eth0"), "name"),
                 (self.ssh(1, hostname="router"), "hostname"), (self.ssh(1, mac=MAC_A), "name"),
                 (self.ssh(1, mac=MAC_C), "name"), (self.local(1, MAC_E, MAC_A), "name"))
        outcomes = []
        for batch, field in cases:
            with self.subTest(batch=batch, field=field):
                answer = self.explain(batch, field)
                named = [entry["device_id"] for entry in answer["candidates"]
                         if entry["assessment"] == "meets_identity_rule"]
                self.assertEqual("reconcile_batch" in self.actions(answer), bool(named))
                self.apply(batch, 1)
                after = self.explain(batch, field)
                self.assertEqual([after["established"]["device_id"]] if after["established"] else [], named)
                outcomes.append(bool(named))
        self.assertEqual(outcomes, [True, False, False, False, False, True, True, False, True, True])

    def test_same_address_on_another_network_is_shown_but_never_counted(self):
        site = config.validate_policy({**self.raw, "networks": {
            name: self.raw["networks"]["lab"] for name in ("lab", "site-b")}}, self.home)
        phone, _ = self.known("Phone", mac=MAC_A, address=IP_A, private_mac=PRIVATE_MAC)
        alone = self.explain(self.ping(5, PRIVATE_MAC, IP_A))
        self.assertEqual((alone["status"], alone["address_context"]["records"]), ("supported_candidate", []))
        # The same private address in another profile, and in another network of this profile.
        self.ping(1, MAC_B, IP_A, apply=True, policy=self.second_profile())
        self.ping(2, MAC_C, IP_A, apply=True, policy=site, network="site-b")
        elsewhere = {self.owner(MAC_B): (str(self.home / "second"), "lab"),
                     self.owner(MAC_C): (str(self.home), "site-b")}

        batch = self.ping(5, PRIVATE_MAC, IP_A)
        answer = self.explain(batch)
        self.assertEqual((answer["status"], answer["candidates"], answer["next_actions"]),
                         (alone["status"], alone["candidates"], alone["next_actions"]))
        shown = answer["address_context"]
        self.assertEqual({entry["device_id"]: (entry["evidence"]["policy_context"], entry["evidence"]["scope_name"])
                          for entry in shown["records"]}, elsewhere)
        self.assertEqual(({entry["origin"] for entry in shown["records"]}, shown["omitted_count"]),
                         ({"other_scope"}, 0))
        self.assertIn("neither support nor contradict", shown["meaning"])
        # The ordinary evidence item keeps listing every current holder, as before.
        item = self.read({"evidence_id": self.original(batch)})["evidence"][0]
        self.assertEqual(item["current_address_candidate_device_ids"], sorted([phone, *elsewhere]))

        # An address-only reply suggests only its own network's holder, and no foreign assignment to end.
        answer = self.explain(self.ping(5, None, IP_A))
        self.assertEqual((self.judged(answer), self.actions(answer)),
                         ({phone: ("weak", ["address"], [])}, ["leave_unresolved"]))
        self.assertTrue(answer["candidates"][0]["current"]["holds_observed_address"])

    def test_foreign_or_unplaced_address_alone_suggests_no_device(self):
        second = self.second_profile()
        self.ping(0, MAC_B, IP_A, apply=True, policy=second)
        operator = core.create_device(self.store, "Operator record", now=day(0))["device_id"]
        core.add_address(self.store, core.add_interface(self.store, operator, "eth0", MAC_C, now=day(0)), IP_A, 24,
                         now=day(0))
        for mac, needs in ((None, "universal_mac"), (MAC_D, "reconciliation")):
            with self.subTest(mac=mac):
                answer = self.explain(self.ping(1, mac, IP_A))
                self.assertEqual((answer["status"], answer["candidates"], self.needs(answer)),
                                 ("no_candidate", [], [needs]))
                self.assertEqual({entry["device_id"]: entry["origin"]
                                  for entry in answer["address_context"]["records"]},
                                 {self.owner(MAC_B): "other_scope", operator: "not_recorded"})
        self.assertIn("would record a new device", answer["next_actions"][0]["why"])
        # A universal MAC still identifies its device on any network.
        answer = self.explain(self.ping(1, MAC_B, IP_A))
        self.assertEqual(self.judged(answer), {self.owner(MAC_B): ("meets_identity_rule", ["universal_mac"], [])})

        # Context is a sample that says how much it leaves out.
        for number in range(6):
            self.ping(1, f"00:11:22:33:55:{number:02x}", IP_A, apply=True, policy=second)
        small = replace(self.policy, limits=replace(self.policy.limits, result_count=10))
        shown = self.explain(self.ping(2, None, IP_A), policy=small)["address_context"]
        self.assertEqual((len(shown["records"]), shown["omitted_count"]), (5, 3))

    def test_one_assignment_seen_on_two_networks_counts_only_its_own_evidence(self):
        first = self.ping(0, MAC_A, IP_A, apply=True)
        later = self.ping(4, MAC_A, IP_A, apply=True, policy=self.second_profile())
        self.assertEqual(self.store.connection.execute("SELECT COUNT(*) FROM addresses").fetchone()[0], 1)
        support, = self.explain(self.ping(2, None, IP_A))["candidates"][0]["supports"]
        # The shared row was last updated by the other network, after this observation.
        self.assertEqual((support["timing"], support["last_seen"], support["evidence"]["batch_id"]),
                         ("last_recorded_before_observation", storage.timestamp(day(0)), first))
        self.assertNotEqual(support["evidence"]["batch_id"], later)

    def test_context_accounts_for_every_foreign_observation_of_a_shared_assignment(self):
        second = self.second_profile()
        self.ping(0, MAC_A, IP_A, apply=True)
        reply = self.ping(2, None, IP_A)
        alone = self.explain(reply)
        self.assertEqual((alone["address_context"]["omitted_count"], alone["status"]), (0, "no_safe_match"))
        foreign = [self.ping(number, MAC_A, IP_A, apply=True, policy=second) for number in range(3, 6)]
        self.assertEqual(self.store.connection.execute("SELECT COUNT(*) FROM addresses").fetchone()[0], 1)
        answer = self.explain(reply, policy=self.limited(2))
        shown = answer["address_context"]
        self.assertEqual(shown["omitted_count"], 1)
        self.assertEqual([(entry["device_id"], entry["origin"], entry["evidence"]["batch_id"],
                           entry["evidence"]["policy_context"], entry["evidence"]["observed_at"])
                          for entry in shown["records"]],
                         [(self.owner(MAC_A), "other_scope", foreign[index], str(self.home / "second"),
                           storage.timestamp(day(index + 3))) for index in (2, 1)])
        # Only this scope's evidence is judged: same support, times, stored IDs and advice as before.
        self.assertEqual((self.judged(answer), answer["candidates"][0]["supports"], answer["next_actions"]),
                         (self.judged(alone), alone["candidates"][0]["supports"], alone["next_actions"]))

        foreign += [self.ping(number, MAC_A, IP_A, apply=True, policy=second) for number in range(6, 10)]
        shown = self.explain(reply)["address_context"]
        self.assertEqual((shown["omitted_count"], [entry["evidence"]["batch_id"] for entry in shown["records"]]),
                         (2, foreign[:1:-1]))

    def test_context_counts_repeated_foreign_and_unplaced_records_once_each(self):
        for number in range(1, 4):
            self.ping(number, MAC_B, IP_B, apply=True, policy=self.second_profile())
        reply = self.ping(5, None, IP_B)
        shown = self.explain(reply, policy=self.limited(1))["address_context"]
        self.assertEqual((shown["omitted_count"], len(shown["records"])), (2, 1))

        # An operator's address has one observation without a network.
        interface = core.add_interface(self.store, self.device, "eth0", MAC_C, now=day(0))
        by_hand = core.add_address(self.store, interface, IP_B, 24, now=day(4))
        # A stored assignment may have no address observation attached; it is still one record.
        name = self.store.connection.execute(
            "SELECT id FROM observations WHERE entity_id=? AND field='name'", (interface,)).fetchone()[0]
        with self.store.transaction():
            self.store.connection.execute(
                "INSERT INTO addresses VALUES (?,?,?,?,?,?,?,?,?,NULL)",
                ("bare", interface, IP_B, 32, 4, "user", storage.timestamp(day(0)), storage.timestamp(day(0)), name))
        def origins():
            context = self.explain(reply)["address_context"]
            self.assertEqual(context["omitted_count"], 0)
            return [(entry["assignment_id"], entry["origin"]) for entry in context["records"]]
        foreign = self.store.connection.execute(
            "SELECT a.id FROM addresses a JOIN interfaces i ON i.id=a.interface_id WHERE i.mac_address=?",
            (MAC_B,)).fetchone()[0]
        seen = [(foreign, "other_scope")] * 3
        self.assertEqual(origins(), [(by_hand, "not_recorded"), *seen, ("bare", "not_recorded")])
        # Ended assignments follow active ones, however recent they are.
        core.end_address(self.store, by_hand, now=day(6))
        self.assertEqual(origins(), [*seen, ("bare", "not_recorded"), (by_hand, "not_recorded")])
        self.assertEqual(self.explain(reply)["candidates"], [])

    def test_established_and_candidate_answers_share_one_device_bound(self):
        holder, _ = self.known("Address holder", mac=MAC_B, address=IP_A)
        first = self.ping(1, MAC_A, IP_A)
        self.ping(2, MAC_A, IP_B, apply=True)
        owner, _ = self.known("MAC owner", mac=MAC_C)
        pending = self.ping(3, MAC_C, IP_A)

        # Two devices, each matching a different signal, fit a bound of two.
        settled = self.explain(first, policy=self.limited(2))["established"]
        self.assertEqual((settled["device_id"], settled["identity_state"]),
                         (self.owner(MAC_A), "subsequently_resolved"))
        self.assertEqual([(entry["reason"], entry["device_ids"]) for entry in settled["contradictions"]],
                         [("address_on_other_device", [holder])])
        self.assertEqual(set(self.judged(self.explain(pending, policy=self.limited(2)))), {owner, holder})
        # A bound of one refuses both instead of dropping the conflicting device.
        for batch in (pending, first):
            with self.subTest(batch=batch):
                refused = self.read({"evidence_id": self.original(batch)}, policy=self.limited(1))
                self.assertIn("bounds", refused.get("error", "answered"))

    def test_contradictions_cite_the_records_they_rest_on(self):
        holder, assignment = self.known("Holder", mac=MAC_A, address=IP_A)
        newcomer = self.explain(self.ping(1, MAC_C, IP_A))["candidates"][0]["contradictions"]
        self.assertEqual([entry["reason"] for entry in newcomer], ["different_mac"])
        rows = [self.stored(record["evidence_id"]) for record in newcomer[0]["evidence"]]
        self.assertIn(assignment, [row["entity_id"] for row in rows])
        self.assertTrue(all(MAC_A in row["subject_anchor"] + row["value_json"] for row in rows))

        clone, _ = self.known("Clone", mac=MAC_A)
        for entry in self.explain(self.ping(1, MAC_A, IP_B))["candidates"]:
            conflict, = entry["contradictions"]
            self.assertEqual(conflict["device_ids"], [clone if entry["device_id"] == holder else holder])

        alias = self.update("ssh_alias", ALIAS, now=day(0))["observation_id"]
        hostname = self.update("hostname", "recorded", now=day(0))["observation_id"]
        batch = self.ssh(1, hostname="reported")
        own, = self.explain(batch, "hostname")["candidates"]
        conflict, = own["contradictions"]
        self.assertEqual((conflict["reason"], [record["evidence_id"] for record in conflict["evidence"]],
                          conflict["reported_evidence_id"]),
                         ("different_hostname", [hostname], self.original(batch, "hostname")))
        self.update("ssh_alias", ALIAS, device=holder, now=day(0))
        other, = [entry for entry in self.explain(batch, "hostname")["candidates"] if entry["device_id"] == holder]
        self.assertEqual([record["evidence_id"] for record in other["contradictions"][0]["evidence"]], [alias])

    def test_new_local_interface_joins_the_host_its_batch_already_identifies(self):
        host, _ = self.known("This host", mac=MAC_A)
        def reported(batch, mac):
            return self.store.connection.execute(
                "SELECT id FROM observations WHERE batch_id=? AND entity_id IS NULL AND subject_anchor LIKE ?",
                (batch, f"%{mac}%")).fetchone()[0]
        batch = self.local(1, MAC_A, MAC_B)
        new = reported(batch, MAC_B)
        answer = self.read({"evidence_id": new})["identification"]
        self.assertEqual((answer["status"], self.judged(answer)),
                         ("supported_candidate", {host: ("meets_identity_rule", ["local_host"], [])}))
        self.assertEqual(self.actions(answer)[0], "reconcile_batch")
        self.assertNotIn("new device", answer["next_actions"][0]["why"])
        self.assertEqual(self.apply(batch, 1)["new"], [])
        self.assertEqual((self.owner(MAC_B), self.read({"evidence_id": new})["identification"]["status"]),
                         (host, "established"))

        # Nothing in this batch is recorded yet, so a new device is still the right advice.
        batch = self.local(2, MAC_C)
        answer = self.explain(batch, "name")
        self.assertEqual(answer["status"], "no_candidate")
        self.assertIn("would record a new device", answer["next_actions"][0]["why"])
        self.assertEqual(self.apply(batch, 2)["new"], [self.owner(MAC_C)])

        # Interfaces already split over two devices select neither; reconciliation would add a third.
        batch = self.local(3, MAC_D, MAC_A, MAC_C)
        answer = self.read({"evidence_id": reported(batch, MAC_D)})["identification"]
        self.assertEqual((answer["status"], self.judged(answer)), ("no_safe_match", dict.fromkeys(
            (host, self.owner(MAC_C)), ("contradicted", ["local_host"], ["local_host_on_other_device"]))))
        self.assertEqual(self.actions(answer)[:2], ["leave_unresolved", "reconcile_batch"])
        self.assertIn("would record a new device", answer["next_actions"][1]["why"])
        self.assertEqual(self.apply(batch, 3)["new"], [self.owner(MAC_D)])

    def test_inspection_without_a_mac_can_resolve_later_but_an_address_only_reply_cannot(self):
        first = self.ssh(0, hostname="router", reports_alias=False)
        self.assertEqual(self.apply(first, 0)["unresolved_total_count"], 1)
        reply = self.ping(0, None, IP_A, apply=True)
        self.assertEqual(self.explain(first, "hostname")["status"], "no_candidate")

        self.update("ssh_alias", ALIAS, now=day(1))
        # The alias is read in the profile that collected the batch, not in the reader's.
        shared = self.second_profile()
        self.assertEqual(self.judged(self.explain(first, "hostname", policy=shared)),
                         {self.device: ("meets_identity_rule", ["ssh_alias"], [])})
        self.apply(self.ssh(2, hostname="router"), 2)
        self.ping(2, MAC_A, IP_A, apply=True)
        answer = self.explain(first, "hostname")
        self.assertEqual((answer["established"]["device_id"], answer["established"]["identity_state"]),
                         (self.device, "subsequently_resolved"))
        self.assertEqual(self.explain(reply)["status"], "no_safe_match")

    def authorizing(self, *aliases):
        hosts = {f"host-{index}": {"alias": alias, "inspect": True} for index, alias in enumerate(aliases)}
        return config.validate_policy({**self.raw, "ssh": {"enabled": True, "hosts": hosts}}, self.home)

    def reviews(self, answer):
        return [entry for entry in answer["next_actions"] if entry["action"] == "review_inspection_access"]

    def test_saved_advice_cannot_select_another_host_after_an_alias_is_authorized(self):
        self.update("ssh_alias", ALIAS, now=day(0))
        before = self.authorizing(ALIAS)
        batch = self.ssh(1, mac=MAC_A)
        review, = self.reviews(self.explain(batch, "name", policy=before))

        # Policy then authorizes another host under an alias spelled like this device's ID.
        # Inspection reads the alias first, so the same string now selects that other host.
        after = self.authorizing(ALIAS, self.device)
        def resolved(policy):
            return ssh_identity.resolve_target(policy, {"target": self.device}, time.monotonic() + 5)
        self.assertEqual((resolved(before), resolved(after)), (ALIAS, self.device))

        # The saved advice still reads the device it was about, and shows its current mapping.
        for policy, authorized in ((before, True), (after, True), (self.authorizing(self.device), False)):
            shown, = self.read({"view": "devices", **review["parameters"]}, policy=policy)["devices"]
            self.assertEqual(shown["id"], self.device)
            self.assertEqual([(entry["alias"], entry["authorized_for_atlas_ssh_inspection"])
                              for entry in shown["access"]], [(ALIAS, authorized)])
        self.assertIn("verify independently which host", review["why"])
        self.assertIn("Do not use the device ID", review["why"])

        # The collision itself changes nothing; without one unambiguous alias nothing is suggested.
        self.assertEqual(self.reviews(self.explain(batch, "name", policy=after)), [review])
        self.assertEqual(self.reviews(self.explain(batch, "name", policy=self.authorizing(self.device))), [])
        other, _ = self.known("Other")
        self.update("ssh_alias", ALIAS, device=other, now=day(0))
        self.assertEqual(self.reviews(self.explain(batch, "name", policy=after)), [])

    def test_address_conflict_advice_never_ends_an_assignment_shared_with_another_network(self):
        first, assignment = self.known("First", mac=MAC_A, address=IP_A)
        second, _ = self.known("Second", mac=MAC_B, address=IP_A)
        reply, shared = self.ping(5, None, IP_A), self.second_profile()
        self.ping(3, MAC_A, IP_A, apply=True, policy=shared)
        answer = self.explain(reply)
        # The conflict is on this network, but First's one assignment is also evidence for the other.
        self.assertEqual(set(self.judged(answer)), {first, second})
        self.assertEqual([(entry["assignment_id"], entry["origin"]) for entry in answer["address_context"]["records"]],
                         [(assignment, "other_scope")])
        review, = [entry for entry in answer["next_actions"] if entry["action"] == "review_address_assignments"]
        self.assertEqual((review["tool"], review["effect"]), ("network_query", "read_only"))
        self.assertNotIn("end-address", json.dumps(answer))
        for text in ("no reason to end an assignment", "can span networks", "cannot rule that out"):
            self.assertIn(text, review["why"])
        listed = self.read({"view": "devices", **review["parameters"]})["devices"]
        self.assertEqual({entry["id"] for entry in listed}, {first, second})

        # Sightings attached to no assignment, pending or MAC-less, are outside the sample and its count.
        loose = [self.ping(4, MAC_A, IP_A, policy=shared), self.ping(4, None, IP_A, apply=True, policy=shared)]
        self.assertEqual(self.explain(reply)["address_context"], answer["address_context"])
        self.assertIn("neither shown nor counted", answer["address_context"]["meaning"])
        sightings = {entry["id"] for entry in self.read({"address": IP_A})["evidence"]}
        self.assertLessEqual({self.original(batch) for batch in loose}, sightings)
        # Once attached, the pending sighting becomes a context record.
        self.apply(loose[0], 6, policy=shared)
        records = self.explain(reply)["address_context"]["records"]
        self.assertEqual((len(records), records[0]["evidence"]["batch_id"]), (2, loose[0]))

    def test_too_many_stored_aliases_remove_only_the_access_review(self):
        device, _ = self.known("Router", mac=MAC_A)
        # The old aliases were recorded while an earlier policy still authorized them.
        earlier = config.validate_policy({**self.raw, "ssh": {"enabled": True, "hosts": {
            alias: {"alias": alias, "inspect": True} for alias in (ALIAS, "old-one", "old-two")}}}, self.home)
        with storage.Store(earlier, writable=True) as store:
            for alias in earlier.authorized_aliases:
                core.apply_update(store, updates.operator_update(
                    {"device_id": device, "field": "ssh_alias", "value": alias}, earlier), now=day(0))
        pending = self.ping(1, MAC_A, IP_A)
        fits = self.explain(pending, policy=self.limited(3))
        self.assertEqual(self.actions(fits), ["reconcile_batch", "review_inspection_access", "leave_unresolved"])

        # Two of the three aliases are no longer authorized, but they still exceed a bound of two.
        small = self.limited(2)
        self.assertNotIn("error", self.read({"evidence_id": self.original(pending)}, policy=small))
        answer = self.explain(pending, policy=small)
        self.assertEqual((answer["status"], answer["candidates"]), ("supported_candidate", fits["candidates"]))
        self.assertEqual(self.actions(answer), ["reconcile_batch", "leave_unresolved"])
        # Inspection itself keeps refusing that device.
        with self.assertRaisesRegex(ValueError, "alias count exceeds bound"):
            ssh_identity.resolve_target(small, {"target": device}, time.monotonic() + 5)

        # One alias stored for more devices than the bound is just as unsafe to suggest.
        other, _ = self.known("Other", mac=MAC_B)
        self.update("ssh_alias", ALIAS, device=other, now=day(0))
        answer = self.explain(self.ping(1, MAC_B, IP_B), policy=self.limited(1))
        self.assertEqual((self.judged(answer), self.actions(answer)),
                         ({other: ("meets_identity_rule", ["universal_mac"], [])},
                          ["reconcile_batch", "leave_unresolved"]))
        # As identity evidence, the same overflow still refuses, and so does any unrelated failure.
        inspected = self.original(self.ssh(1, hostname="router"), "hostname")
        self.assertIn("bounds", self.read({"evidence_id": inspected}, policy=self.limited(1))["error"])
        with patch.object(identification, "mapped_alias", side_effect=ValueError("synthetic failure")):
            self.assertIn("error", self.read({"evidence_id": self.original(pending)}))

    def foreign_alias(self, device, profile):
        """Another profile sharing this store associates its own alias with the device."""
        policy = config.validate_policy(
            {**self.raw, "store": {"shared_sqlite_path": str(self.policy.database)}}, self.home / profile)
        with storage.Store(policy, writable=True) as store:
            core.apply_update(store, updates.operator_update(
                {"device_id": device, "field": "ssh_alias", "value": ALIAS}, policy), now=day(0))

    def test_other_profiles_aliases_remove_an_access_review_that_would_refuse(self):
        self.update("ssh_alias", ALIAS, now=day(0))
        batch, small = self.ssh(1, hostname="router"), self.limited(2)
        self.foreign_alias(self.device, "second")
        # One local and one foreign alias fit a bound of two; explain() also runs the lookup.
        fits = self.explain(batch, "hostname", policy=small)
        self.assertEqual(self.actions(fits), ["reconcile_batch", "review_inspection_access", "leave_unresolved"])
        review, = self.reviews(fits)

        # The local alias is unchanged, but the device query counts every profile's aliases.
        self.foreign_alias(self.device, "third")
        self.assertIn("bounds", self.read({"view": "devices", **review["parameters"]}, policy=small)["error"])
        answer = self.explain(batch, "hostname", policy=small)
        self.assertEqual((answer["status"], answer["candidates"], answer["missing"]),
                         (fits["status"], fits["candidates"], fits["missing"]))
        self.assertEqual(self.actions(answer), ["reconcile_batch", "leave_unresolved"])
        self.assertNotIn(str(self.home / "third"), json.dumps(answer))
        self.assertEqual(self.reviews(self.explain(batch, "hostname", policy=self.limited(3))), [review])

    def test_device_lookups_over_a_record_bound_are_not_suggested(self):
        small = self.limited(3)
        first, _ = self.known("First", mac=MAC_A, address=IP_A)
        self.known("Second", mac=MAC_B, address=IP_A)
        conflict, linked = self.ping(5, None, IP_A), self.ping(5, MAC_A, IP_A, apply=True)
        for number in range(3):
            self.foreign_alias(first, f"profile-{number}")
        self.assertEqual(self.actions(self.explain(conflict, policy=small)),
                         ["leave_unresolved", "review_address_assignments"])
        self.assertEqual(self.actions(self.explain(linked, policy=small)), ["read_device"])
        # One holder over the bound makes the address query refuse for all of them.
        self.foreign_alias(first, "profile-3")
        for params in ({"device_id": first}, {"address": IP_A}):
            self.assertIn("bounds", self.read({"view": "devices", **params}, policy=small)["error"])
        self.assertEqual(self.actions(self.explain(conflict, policy=small)), ["leave_unresolved"])
        answer = self.explain(linked, policy=small)
        self.assertEqual((answer["status"], answer["established"]["device_id"], answer["next_actions"]),
                         ("established", first, []))
        # History still answers, but with past observations only: no current record and no access list.
        history = self.read({"view": "history", "device_id": first}, policy=small)
        self.assertTrue(history["observations"])
        self.assertNotIn("devices", history)
        self.assertFalse(any({"access", "authorized_for_atlas_ssh_inspection"} & set(row)
                             for row in history["observations"]))

        def addresses(number):
            self.ping(6, MAC_C, f"192.0.2.{100 + number}", apply=True)
        def interfaces(number):
            core.add_interface(self.store, self.owner(MAC_D), f"extra{number}", now=day(6))
        for mac, address, add in ((MAC_C, "192.0.2.30", addresses), (MAC_D, "192.0.2.40", interfaces)):
            with self.subTest(records=add.__name__):
                batch = self.ping(5, mac, address, apply=True)
                for number in range(2):
                    add(number)
                self.assertEqual(self.actions(self.explain(batch, policy=small)), ["read_device"])
                add(2)
                self.assertIn("bounds", self.read(
                    {"view": "devices", "device_id": self.owner(mac)}, policy=small)["error"])
                self.assertEqual(self.actions(self.explain(batch, policy=small)), [])

    def test_a_network_name_given_another_cidr_is_never_offered_for_collection(self):
        reply, pending = self.ping(1, None, IP_A), self.ping(1, MAC_A, IP_A)
        saved = self.explain(reply)
        apply, _ = self.explain(pending)["next_actions"]
        replaced = config.validate_policy({**self.raw, "networks": {
            "lab": {**self.raw["networks"]["lab"], "cidr": "198.51.100.0/24"}}}, self.home)
        # Discovery binds only a name, so the same request now means another network. Nothing is collected here.
        request = {"network": "lab", "mode": "passive"}
        self.assertEqual([discovery.validate_request(request, policy)[0].cidr for policy in (self.policy, replaced)],
                         ["192.0.2.0/24", "198.51.100.0/24"])
        for policy, unchanged in ((self.policy, True), (replaced, False)):
            with self.subTest(unchanged=unchanged):
                answer = self.explain(reply, policy=policy)
                self.assertEqual((answer, self.actions(answer)), (saved, ["leave_unresolved"]))
                need, = answer["missing"]
                for text in ("universal MAC", "configured_scopes (view=status)", "batch.scope_value"):
                    self.assertIn(text, need["meaning"])
                # The check it describes tells the two networks apart.
                scope, = self.read({"view": "status"}, policy=policy)["configured_scopes"]
                batch = self.read({"evidence_id": self.original(reply)}, policy=policy)["evidence"][0]["batch"]
                self.assertEqual((scope["name"], scope["cidr"] == batch["scope_value"]),
                                 (batch["scope_name"], unchanged))
        # A saved reconcile action names the stored batch, which its receiver does check against the scope.
        self.assertNotIn("reconcile_batch", self.actions(self.explain(pending, policy=replaced)))
        refused = json.loads(tools.Handlers(lambda: replaced).reconcile(apply["parameters"]))
        self.assertIn("stored scope no longer matches", refused["error"])

    def no_mac_advice(self, answer):
        return next(entry["meaning"] for entry in answer["missing"] if entry["need"] == "universal_mac")

    def test_only_the_originating_profile_can_add_address_support(self):
        second = self.second_profile()
        reply = self.ping(1, None, IP_A, policy=second)
        # The reader's own network has the same name and CIDR, so the CIDR check alone would pass.
        scope, = self.read({"view": "status"})["configured_scopes"]
        batch = self.read({"evidence_id": self.original(reply)})["evidence"][0]["batch"]
        self.assertEqual((scope["name"], scope["cidr"], batch["local_policy_context"]),
                         (batch["scope_name"], batch["scope_value"], False))
        advice = self.no_mac_advice(self.explain(reply))
        for text in ("batch.local_policy_context", "current profile", "authority", "configured_scopes"):
            self.assertIn(text, advice)
        self.assertNotIn(str(second.home), advice)
        self.assertNotIn("local_policy_context", self.no_mac_advice(self.explain(reply, policy=second)))

        # That is what happens: the reader's evidence stays context, the originating profile's counts.
        self.ping(2, MAC_A, IP_A, apply=True)
        for policy in (self.policy, second):
            answer = self.explain(reply, policy=policy)
            self.assertEqual((answer["status"], answer["candidates"]), ("no_candidate", []))
            self.assertEqual([entry["origin"] for entry in answer["address_context"]["records"]], ["other_scope"])
        self.ping(3, MAC_B, IP_A, apply=True, policy=second)
        for policy in (self.policy, second):
            answer = self.explain(reply, policy=policy)
            self.assertEqual((answer["status"], self.judged(answer), self.actions(answer)),
                             ("no_safe_match", {self.owner(MAC_B): ("weak", ["address"], [])}, ["leave_unresolved"]))

    def test_network_advice_is_only_for_network_observations_without_a_mac(self):
        at, inspected = storage.timestamp(day(1)), self.ssh(1, hostname="router")
        unnamed = batches.Observation("interface", batches.Anchor("unresolved", "ssh_interface_0"), "name", "tun0", at)
        tunnel = batches.store_batch(self.store, "ssh", ALIAS, at, at, "complete", (batches.Probe(
            "ssh_inventory", "success", at, at, "exact_target", ALIAS, "ssh_response", observations=(unnamed,)),))
        # An SSH hostname is anchored by its alias; an SSH interface without a MAC has no network to compare.
        for batch, field, anchor, needs in (
                (inspected, "hostname", "alias", ["reconciliation"]), (tunnel, "name", "unresolved", ["universal_mac"]),
                (self.ping(1, PRIVATE_MAC, IP_A), "assignment", "mac", ["universal_mac"])):
            with self.subTest(field=field, anchor=anchor):
                item = self.read({"evidence_id": self.original(batch, field)})["evidence"][0]
                answer = self.explain(batch, field)
                self.assertEqual((item["subject_anchor"]["kind"], self.needs(answer)), (anchor, needs))
                for text in ("configured_scopes", "CIDR", "local_policy_context"):
                    self.assertNotIn(text, json.dumps(answer["missing"]))
        self.assertIn("configured_scopes", self.no_mac_advice(self.explain(self.ping(1, None, IP_A))))

    def test_only_the_address_row_of_a_local_interface_without_a_mac_gets_address_advice(self):
        at, second = storage.timestamp(day(1)), self.second_profile()
        # The collector's own parser splits one interface into address, name and state rows.
        found = discovery_parse.addresses(json.dumps([{"ifname": "tun0", "operstate": "UNKNOWN", "addr_info": [
            {"local": IP_A, "prefixlen": 24}]}]).encode(), "192.0.2.0/24", at, self.policy)
        tunnel = batches.store_batch(self.store, "local_passive", "lab", at, at, "complete", (batches.Probe(
            "interfaces", "success", at, at, "local_host", "192.0.2.0/24", "local_interface", observations=found),))
        self.assertEqual(self.apply(tunnel, 1)["unresolved_total_count"], 3)

        def check(address_status, address_candidates):
            for field, address in (("name", None), ("state", None), ("assignment", IP_A)):
                for policy in (self.policy, second):
                    with self.subTest(field=field, local=policy is self.policy, address_status=address_status):
                        item = self.read({"evidence_id": self.original(tunnel, field)}, policy=policy)["evidence"][0]
                        self.assertEqual(
                            (item["subject_anchor"]["kind"], item["batch"]["scope_kind"], item["address"],
                             item["identity_state"], item["resolved_device_ids"]),
                            ("unresolved", "network", address, "reconciled_unresolved", []))
                        answer = self.explain(tunnel, field, policy=policy)
                        self.assertEqual((self.needs(answer), self.actions(answer)),
                                         (["universal_mac"], ["leave_unresolved"]))
                        self.assertEqual((answer["status"], self.judged(answer)),
                                         (address_status, address_candidates) if address else ("no_candidate", {}))
                        advice = self.no_mac_advice(answer)
                        for text in ("through the address", "configured_scopes", "CIDR", "batch is reconciled"):
                            (self.assertIn if address else self.assertNotIn)(text, advice)
                        (self.assertNotIn if address else self.assertIn)("no address of its own", advice)

        check("no_candidate", {})
        # Stored evidence at the address counts only once reconciled, and then only for the address row.
        later = self.ping(2, MAC_A, IP_A)
        check("no_candidate", {})
        self.apply(later, 2)
        check("no_safe_match", {self.owner(MAC_A): ("weak", ["address"], [])})

    def test_shared_profile_reads_the_explanation_without_gaining_authority(self):
        self.ping(0, MAC_A, IP_A, apply=True)
        pending, reply = self.ping(1, MAC_A, IP_A), self.ping(1, None, IP_A)
        local = self.explain(pending)
        shared = self.second_profile()
        foreign = self.explain(pending, policy=shared)
        self.assertEqual(foreign["candidates"], local["candidates"])
        self.assertEqual(self.actions(foreign), ["leave_unresolved"])
        self.assertEqual(self.actions(self.explain(reply, policy=shared)), ["leave_unresolved"])
        # Revoking the local grants removes the matching suggestions, not the answer.
        revoked = self.explain(pending, policy=replace(self.policy, networks=()))
        self.assertEqual((revoked["status"], self.actions(revoked)), ("supported_candidate", ["leave_unresolved"]))

        separate = config.validate_policy(self.raw, self.home / "separate")
        refused = self.read({"evidence_id": self.original(pending)}, policy=separate)
        self.assertTrue(refused["error"].startswith("evidence_id: "))
        self.assertNotIn(str(self.home), json.dumps(refused))
        self.assertFalse(separate.database.exists())

    def test_invalid_selections_and_bounds_are_refused(self):
        batch = self.ping(0, MAC_A, IP_A, apply=True)
        evidence_id = self.original(batch)
        copy = self.store.connection.execute("SELECT observation_id FROM addresses").fetchone()[0]
        for params in ({"evidence_id": copy}, {"evidence_id": "unknown"}, {"evidence_id": "x' OR 1=1"},
                       {"evidence_id": None}, {"evidence_id": evidence_id, "batch_id": batch},
                       {"evidence_id": evidence_id, "limit": 1}, {"evidence_id": evidence_id, "summary": False}):
            with self.subTest(params=params):
                self.assertTrue(self.read(params)["error"].startswith("evidence_id: "))
        for view in ("devices", "history", "status", "topology", "changes"):
            self.assertIn("error", self.read({"view": view, "evidence_id": evidence_id}))
        at = storage.timestamp(day(1))
        peer = batches.Observation("neighbor", batches.Anchor("alias", ALIAS, str(self.home)), "cache",
                                   (("dst", IP_B), ("lladdr", MAC_B), ("dev", "eth0"), ("state", "REACHABLE")), at)
        topology = batches.store_batch(self.store, "ssh", ALIAS, at, at, "complete", (batches.Probe(
            "ssh_neigh", "success", at, at, "exact_target", ALIAS, "ssh_response", observations=(peer,)),))
        self.assertIn("view=topology", self.read({"evidence_id": self.original(topology, "cache")})["error"])

        self.known("Second", mac=MAC_B, address=IP_A)
        reply = self.original(self.ping(1, None, IP_A))
        for limits in ({"result_count": 1}, {"output_bytes": 512}):
            small = replace(self.policy, limits=replace(self.policy.limits, **limits))
            with self.subTest(limits=limits):
                self.assertIn("bounds", self.read({"evidence_id": reply}, policy=small)["error"])

    def test_unrelated_history_does_not_consume_the_answer_bounds(self):
        with self.store.transaction():
            for number in range(5000):
                device = storage.identifier()
                self.store.connection.execute("INSERT INTO devices(id,created_at) VALUES (?,?)",
                                              (device, storage.timestamp(day(0))))
                core.append_fact(self.store, "device", device, "hostname", f"host-{number}", "ssh:lab-router",
                                 "observed", storage.timestamp(day(0)), qualified=True, evidence_kind="ssh_response")
        self.update("hostname", "wanted", now=day(0))
        batch = self.ssh(1, hostname="wanted")
        short = replace(self.policy, limits=replace(
            self.policy.limits, operation_timeout_seconds=5, result_count=5, observations=50))
        result = self.read({"evidence_id": self.original(batch, "hostname")}, policy=short)
        self.assertEqual([entry["device_id"] for entry in result["identification"]["candidates"]], [self.device])
        self.assertLess(len(json.dumps(result)), 8192)
