# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic "what needs attention?" answers through the real tool and CLI paths."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
import importlib
import json
import random
from unittest.mock import patch

from helpers import load_package
from test_core import AtlasFixture, NOW

load_package()
batches = importlib.import_module("atlas_test_plugin.batches")
config = importlib.import_module("atlas_test_plugin.config")
core = importlib.import_module("atlas_test_plugin.core")
query = importlib.import_module("atlas_test_plugin.query")
reconcile = importlib.import_module("atlas_test_plugin.reconcile")
storage = importlib.import_module("atlas_test_plugin.storage")
tools = importlib.import_module("atlas_test_plugin.tools")

MAC_A, MAC_B, MAC_C, MAC_D = (f"00:11:22:33:44:{suffix}" for suffix in ("0a", "0b", "0c", "0d"))
PRIVATE_MAC, ZERO_MAC = "02:00:5e:00:00:01", "00:00:00:00:00:00"
IP_A, IP_B, IP_C, IP_D = (f"192.0.2.{host}" for host in (10, 20, 30, 40))
IP_ONLY, IP_CACHED, IP_PHONE = (f"192.0.2.{host}" for host in (50, 60, 70))
SHARED = ("stale_devices", "address_conflicts", "field_conflicts", "mac_conflicts", "ssh_alias_conflicts",
          "unresolved_identities")
LOCAL = ("incomplete_coverage", "unknown_coverage", "unapplied_runs")
UNRESOLVED_STATES = {"reconciled_unresolved", "reconciled_conflicting", "subsequently_unresolved",
                     "subsequently_conflicting"}


def day(number):
    return NOW + timedelta(days=number)


def stamp(number):
    return storage.timestamp(day(number))


class HealthTests(AtlasFixture):
    def setUp(self):
        super().setUp()
        self.today = 20
        clock = patch.object(query, "utc_now", lambda: day(self.today))
        clock.start()
        self.addCleanup(clock.stop)

    def save(self, collector, number, probes, *, apply=True, policy=None, scope="lab"):
        policy = policy or self.policy
        good = sum(probe.outcome == "success" for probe in probes)
        completion = "complete" if good == len(probes) else "partial" if good else "failed"
        with storage.Store(policy, writable=True) as store:
            batch = batches.store_batch(store, collector, scope, stamp(number), stamp(number), completion, probes)
        if apply:
            self.apply(batch, number, policy)
        return batch

    def apply(self, batch, number, policy=None):
        return reconcile.reconcile(policy or self.policy, {"batch_id": batch}, now=day(number))

    def sighting(self, number, anchor, address, state=None):
        anchor = batches.Anchor("mac", anchor) if ":" in anchor else batches.Anchor("unresolved", anchor)
        return batches.Observation("address", anchor, "assignment", (("address", address), ("prefix_length", 32)),
                                   stamp(number), state)

    def probe(self, number, name, kind, coverage, found=(), outcome="success", code="ok"):
        return batches.Probe(name, outcome, stamp(number), stamp(number), coverage[0], coverage[1], kind, code,
                             tuple(found))

    def ping(self, number, replies=(), *, failures=(), **options):
        """Store one ping run; `failures` are (outcome, diagnostic code) of further addresses."""
        found = [self.sighting(number, mac or "ping_" + address.replace(".", "_"), address)
                 for mac, address in replies]
        probes = [self.probe(number, "ping_0", "ping_response", ("none", ""), found)]
        probes += [self.probe(number, f"ping_{index}", "ping_response", ("none", ""), (), *failure)
                   for index, failure in enumerate(failures, 1)]
        probes.append(self.probe(number, "ping_coverage", "ping_response", ("none", ""), (), "command_failed",
                                 "incomplete_scope") if failures else
                      self.probe(number, "ping_coverage", "ping_response", ("exact_network", "192.0.2.0/24")))
        return self.save("ping", number, tuple(probes), **options)

    def passive(self, number, interfaces=(), neighbors=(), **options):
        """Store one passive run of (name, mac, address) interfaces and (label or mac, address, state) neighbors."""
        found = []
        for name, mac, address in interfaces:
            found += [self.sighting(number, mac, address), batches.Observation(
                "interface", batches.Anchor("mac", mac), "name", name, stamp(number))]
        cached = [self.sighting(number, *neighbor) for neighbor in neighbors]
        coverage = ("local_host", "192.0.2.0/24")
        return self.save("local_passive", number, (
            self.probe(number, "ip_addr", "local_interface", coverage, found),
            self.probe(number, "ip_neigh", "cached_neighbor", coverage, cached)), **options)

    def ssh(self, number, hostname="edge", interfaces=(), *, policy=None, **options):
        policy = policy or self.policy
        anchor = batches.Anchor("alias", "lab-router", str(policy.home))
        found = [batches.Observation("device", anchor, field, value, stamp(number))
                 for field, value in (("ssh_alias", "lab-router"), ("hostname", hostname))]
        for name, mac, address in interfaces:
            found += [batches.Observation("interface", batches.Anchor("mac", mac), "name", name, stamp(number)),
                      self.sighting(number, mac, address)]
        return self.save("ssh", number, (self.probe(
            number, "ssh_address", "ssh_response", ("exact_target", "lab-router"), found),),
            policy=policy, scope="lab-router", **options)

    def owner(self, mac):
        return self.store.connection.execute(
            "SELECT device_id FROM interfaces WHERE mac_address=?", (mac,)).fetchone()[0]

    def hostname(self, device, value, source, number):
        return core.record_direct_fact(self.store, "device", device, "hostname", value, source, "ssh_response",
                                       now=day(number))

    def read(self, params, *, policy=None):
        """Use the registered tool handler, proving no store change or transport."""
        policy = policy or self.policy
        before = self.dump(policy)
        with patch("subprocess.Popen") as spawn, patch("socket.socket") as socket:
            result = json.loads(tools.Handlers(lambda: policy).query(params))
        spawn.assert_not_called()
        socket.assert_not_called()
        self.assertEqual(self.dump(policy), before)
        return result

    def dump(self, policy):
        if not policy.database.exists():
            return None
        with storage.Store(replace(policy, limits=self.policy.limits)) as store:
            return list(store.connection.iterdump())

    def health(self, *, policy=None, **page):
        result = self.read({"view": "health", **page}, policy=policy)
        self.assertNotIn("error", result)
        self.assertFalse(result["discovery_performed"])
        found = self.findings(result)
        self.assertEqual(tuple(found), SHARED + LOCAL)
        self.assertEqual(result["needs_attention"], [name for name, item in found.items() if item["count"]])
        for item in found.values():
            self.assertEqual(item["omitted_count"], item["count"] - len(item["examples"]))
            self.assertTrue(item["unit"] and item["meaning"])
            self.assertTrue(all(example["reason"] for example in item["examples"]))
        self.assertEqual(sum(result["shared_history"]["device_status_counts"].values()),
                         result["shared_history"]["device_count"])
        self.assertEqual(sum(result["collection"]["state_counts"].values()), result["collection"]["scope_count"])
        return result

    def findings(self, result):
        return {item["finding"]: item for item in
                result["shared_history"]["findings"] + result["collection"]["findings"]}

    def problems(self, result):
        return {name: item["count"] for name, item in self.findings(result).items() if item["count"]}

    def states(self, result):
        return {name: count for name, count in result["collection"]["state_counts"].items() if count}

    def mixed(self):
        """Current problems beside repeated evidence of them and problems that were resolved."""
        ids = {}
        self.ping(0, [(MAC_C, IP_C), (None, IP_ONLY)])
        # Resolved: one MAC on two interface names, later on one.
        self.passive(2, [("eth0", MAC_D, IP_D), ("eth0.1", MAC_D, IP_D)])
        self.passive(10, neighbors=[("neighbor_0", IP_CACHED, "INCOMPLETE"), (PRIVATE_MAC, IP_PHONE, "STALE")])
        # The cache position, and so the label, of the same address differs per run.
        ids["passive"] = self.passive(18, [("eth0", MAC_D, IP_D)], [
            (PRIVATE_MAC, IP_PHONE, "REACHABLE"), ("neighbor_1", IP_CACHED, "FAILED")])
        ids["ping"] = self.ping(19, [(MAC_A, IP_A), (MAC_B, IP_A), (MAC_B, IP_B), (MAC_A, IP_B), (None, IP_ONLY)],
                                failures=[("unavailable", "destination_excluded"), ("timeout", "deadline_exceeded"),
                                          ("timeout", "deadline_exceeded")])
        a, b, ids["c"], ids["d"] = (self.owner(mac) for mac in (MAC_A, MAC_B, MAC_C, MAC_D))
        # Resolved: an operator ended one of the two assignments of IP_B.
        core.end_address(self.store, self.store.connection.execute(
            "SELECT a.id FROM addresses a JOIN interfaces i ON i.id=a.interface_id WHERE i.device_id=? AND a.address=?",
            (a, IP_B)).fetchone()[0], now=day(19))
        # Resolved: both sources agree now. Repeating a current disagreement adds no conflict.
        self.hostname(b, "old", "ssh:lab-router", 3)
        for number in (18, 19):
            self.hostname(b, "steady", "ssh:lab-router", number)
            self.hostname(b, "steady", "local_passive", number)
            ids["one"] = self.hostname(a, "one", "ssh:lab-router", number)
            ids["two"] = self.hostname(a, "two", "local_passive", number)
        return {"a": a, "b": b, **ids}

    def test_mixed_history_counts_current_problems_once_and_leads_to_their_records(self):
        ids = self.mixed()
        result = self.health()
        self.assertEqual((result["as_of"], result["stale_before"], result["stale_after_days"]),
                         (stamp(20), stamp(6), 14))
        self.assertEqual(self.problems(result), {
            "stale_devices": 1, "address_conflicts": 1, "field_conflicts": 1, "unresolved_identities": 3,
            "incomplete_coverage": 1, "unknown_coverage": 1})
        self.assertEqual(result["shared_history"]["device_status_counts"],
                         {"observed": 3, "stale": 1, "known": 1, "retired": 0})
        found = self.findings(result)

        stale, = found["stale_devices"]["examples"]
        self.assertEqual((stale["device"]["device_id"], stale["device"]["status"], stale["device"]["last_seen"]),
                         (ids["c"], "stale", stamp(0)))
        record, = self.read(stale["evidence_query"])["observations"]
        self.assertEqual((record["id"], record["observed_at"], record["qualified"]),
                         (stale["last_sighting"]["id"], stamp(0), True))

        shared, = found["address_conflicts"]["examples"]
        self.assertEqual((shared["address"], {item["device"]["device_id"] for item in shared["assignments"]}),
                         (IP_A, {ids["a"], ids["b"]}))
        listed = self.read(shared["evidence_query"])["devices"]
        self.assertEqual({item["evidence"]["id"] for item in shared["assignments"]}, {
            address["observation_id"] for device in listed for interface in device["interfaces"]
            for address in interface["addresses"] if address["ownership_conflict"]})

        field, = found["field_conflicts"]["examples"]
        self.assertEqual((field["device"]["device_id"], field["device"]["hostname"], field["field"]),
                         (ids["a"], None, "hostname"))
        self.assertEqual({(item["id"], item["value"], item["confidence"]) for item in field["evidence"]},
                         {(ids["one"], "one", "observed"), (ids["two"], "two", "observed")})
        detail = self.read(field["evidence_query"])["devices"][0]["fields"]["hostname"]
        self.assertTrue(detail["conflict"])
        self.assertEqual({item["id"] for item in detail["evidence"]}, {ids["one"], ids["two"]})

        unresolved = found["unresolved_identities"]
        self.assertEqual(unresolved["breakdown"], {
            "directly_observed_count": 1, "cached_only_count": 2, "stale_evidence_count": 0,
            "address_on_record_count": 0, "ordinary_host_interface_count": 0})
        self.assertEqual([(item["subject"], item["directly_observed"], item["observation_count"])
                          for item in unresolved["examples"]], [
            ({"kind": "address", "value": IP_ONLY}, True, 1), ({"kind": "mac", "value": PRIVATE_MAC}, False, 1),
            # Two labels of one address: more records, but one problem.
            ({"kind": "address", "value": IP_CACHED}, False, 2)])
        for item in unresolved["examples"]:
            original, = self.read(item["evidence_query"])["evidence"]
            self.assertEqual(original["id"], item["evidence"]["id"])
            self.assertIn(original["identity_state"], UNRESOLVED_STATES)

        self.assertEqual(self.states(result), {"partial": 1, "never_collected": 1, "current": 1})
        partial, = found["incomplete_coverage"]["examples"]
        self.assertEqual((partial["collector"], partial["latest_run"]["batch_id"], partial["shortfalls"]),
                         ("ping", ids["ping"],
                          [{"outcome": "timeout", "diagnostic_code": "deadline_exceeded", "check_count": 2}]))
        run = self.read(partial["evidence_query"])["batch"]
        self.assertEqual((run["id"], run["completion"], run["probe_summary"]["outcome_counts"]["timeout"]),
                         (ids["ping"], "partial", 2))
        missing, = found["unknown_coverage"]["examples"]
        self.assertEqual((missing["collector"], missing["state"], missing["latest_run"]),
                         ("ssh", "never_collected", None))
        self.assertIn("lab-router", self.read(missing["evidence_query"])["authorized_for_atlas_ssh_inspection"])

        # Age and coverage are never turned into an outage, and no path or private field leaks.
        self.assertNotIn('"offline"', json.dumps(result))
        self.assertNotIn(str(self.home), json.dumps(result))
        self.assertEqual(self.cli(["query", "--query-json", '{"view":"health"}']), (0, result))

    def test_fresh_inventory_needs_no_attention(self):
        self.passive(19, [("eth0", MAC_A, IP_A)])
        # An ordinary /24 ping is stored as partial only for its excluded addresses. The
        # loopback of an inspected host has no usable MAC, which is not a problem either.
        batch = self.ping(19, [(MAC_B, IP_B)], failures=[("unavailable", "destination_excluded")] * 2)
        self.ssh(19, interfaces=[("lo", ZERO_MAC, "127.0.0.1"), ("eth0", MAC_C, IP_C)])
        self.assertEqual(self.store.connection.execute(
            "SELECT completion FROM batches WHERE id=?", (batch,)).fetchone()[0], "partial")
        result = self.health()
        self.assertEqual((result["needs_attention"], self.problems(result), result["has_more"]), ([], {}, False))
        self.assertEqual(self.states(result), {"current": 2, "current_except_excluded": 1})
        breakdown = self.findings(result)["unresolved_identities"]["breakdown"]
        self.assertEqual(breakdown["ordinary_host_interface_count"], 1)
        self.assertIn("not that the network is healthy", result["completeness"])

    def test_missing_and_empty_stores_are_unknown_not_healthy(self):
        policy = config.validate_policy(self.raw, self.home / "new")
        missing = self.health(policy=policy)
        self.assertFalse(policy.database.exists())
        self.assertEqual((missing["shared_history"]["device_count"], self.problems(missing)),
                         (0, {"unknown_coverage": 3}))
        with storage.Store(policy, writable=True):
            pass
        self.assertEqual(self.health(policy=policy), missing)
        idle = self.health(policy=config.validate_policy({}, self.home / "idle"))
        self.assertEqual((idle["needs_attention"], idle["collection"]["scope_count"]), ([], 0))
        self.assertIn("may not collect", idle["collection"]["note"])

    def test_each_granted_scope_has_one_coverage_state(self):
        cases = (
            (dict(failures=[("timeout", "deadline_exceeded")]), 19, 20, "partial", "incomplete_coverage"),
            ({}, 1, 20, "outdated", "unknown_coverage"),
            ({}, 1, 15, "current", None),  # exactly stale_after_days old
            (dict(apply=False), 19, 20, "awaiting_reconciliation", "unapplied_runs"),
            ({}, 19, 18, "future_run", "unknown_coverage"))
        for index, (options, number, today, state, finding) in enumerate(cases):
            with self.subTest(state=state):
                policy = config.validate_policy(self.raw, self.home / f"case{index}")
                policy = replace(policy, networks=(replace(policy.networks[0], passive=False),), ssh_enabled=False)
                self.today = today
                batch = self.ping(number, policy=policy, **options)
                result = self.health(policy=policy)
                self.assertEqual(self.states(result), {state: 1})
                self.assertEqual(self.problems(result), {finding: 1} if finding else {})
                if finding:
                    example, = self.findings(result)[finding]["examples"]
                    self.assertEqual((example["state"], example["latest_run"]["batch_id"]), (state, batch))

        # A failed newer run counts, not the good one before it. An old run may lack a coverage record.
        policy = replace(policy, home=self.home / "again", database=self.home / "again.sqlite3")
        self.today = 20
        self.ping(18, policy=policy)
        self.save("ping", 19, (self.probe(19, "ping_0", "ping_response", ("none", ""), (), "timeout", "late"),),
                  policy=policy)
        self.assertEqual(self.states(self.health(policy=policy)), {"failed": 1})
        self.save("ping", 19.5, (self.probe(19.5, "ping_0", "ping_response", ("none", "")),), policy=policy)
        self.assertEqual(self.states(self.health(policy=policy)), {"coverage_not_recorded": 1})
        # A changed CIDR is another scope, and a withdrawn grant is no longer judged.
        moved = replace(policy, networks=(replace(policy.networks[0], cidr="192.0.2.0/25"),))
        result = self.health(policy=moved)
        self.assertEqual((self.states(result), result["collection"]["recorded_scopes_without_current_grant_count"]),
                         ({"never_collected": 1}, 1))

    def test_other_profiles_history_is_shared_but_is_no_local_coverage_or_authority(self):
        other = replace(self.policy, home=self.home / "other-profile")
        self.ping(19, [(None, IP_ONLY)], failures=[("timeout", "deadline_exceeded")], policy=other)
        foreign = self.passive(18, neighbors=[(PRIVATE_MAC, IP_PHONE, "STALE")], policy=other, apply=False)
        # The same alias text in another profile can be another host.
        self.ssh(19, "theirs", policy=other)
        self.ssh(19, "ours")
        result = self.health()
        self.assertEqual(self.problems(result), {"unresolved_identities": 1, "unknown_coverage": 2})
        self.assertEqual(self.states(result), {"never_collected": 2, "current": 1})
        item, = self.findings(result)["unresolved_identities"]["examples"]
        self.assertFalse(item["local_policy_context"])
        runs = result["shared_history"]["other_profile_runs"]
        self.assertEqual((runs["count"], runs["latest_completion_counts"]),
                         (3, {"complete": 2, "partial": 1, "failed": 0}))
        self.assertIn("permits no collection", runs["meaning"])
        passive = next(run for run in runs["examples"] if run["collector"] == "local_passive")
        self.assertEqual((passive["batch_id"], passive["applied"]), (foreign, False))
        self.assertFalse(self.read(passive["evidence_query"])["batch"]["local_policy_context"])
        self.assertNotIn("other-profile", json.dumps(result))

        # Both profiles see the same shared findings, but each only its own collection status.
        theirs = self.health(policy=other)
        self.assertEqual([(entry["finding"], entry["count"]) for entry in theirs["shared_history"]["findings"]],
                         [(entry["finding"], entry["count"]) for entry in result["shared_history"]["findings"]])
        self.assertEqual(self.states(theirs), {"partial": 1, "awaiting_reconciliation": 1, "current": 1})
        reader = self.health(policy=replace(self.policy, home=self.home / "reader", networks=(), ssh_enabled=False))
        self.assertEqual((reader["collection"]["scope_count"], reader["shared_history"]["other_profile_runs"]["count"]),
                         (0, 4))

    def test_identity_conflicts_and_an_unidentified_inspected_host(self):
        first, second, old = (core.create_device(self.store, name, now=NOW)["device_id"]
                              for name in ("First", "Second", "Old"))
        for device in (first, second, old):
            core.add_interface(self.store, device, "eth0", MAC_A, now=NOW)
        for device in (first, second):
            self.update("ssh_alias", "lab-router", device=device)
        # One host with several unattached records is one unresolved host.
        batch = self.ssh(19, interfaces=[("lo", ZERO_MAC, "127.0.0.1"), ("eth0", MAC_B, IP_B)])
        result = self.health()
        self.assertEqual(self.problems(result), {"mac_conflicts": 1, "ssh_alias_conflicts": 1,
                                               "unresolved_identities": 1, "unknown_coverage": 2})
        found = self.findings(result)
        mac, = found["mac_conflicts"]["examples"]
        self.assertEqual((mac["mac_address"], {item["device_id"] for item in mac["devices"]}),
                         (MAC_A, {first, second, old}))
        detail = self.read(mac["devices"][0]["evidence_query"])["devices"][0]["interfaces"][0]
        self.assertEqual((detail["mac_address"], detail["identity_uncertain"]), (MAC_A, True))
        alias, = found["ssh_alias_conflicts"]["examples"]
        self.assertEqual((alias["alias"], alias["local_policy_context"],
                          {item["device_id"] for item in alias["devices"]}), ("lab-router", True, {first, second}))
        self.assertTrue(self.read(alias["devices"][0]["evidence_query"])["devices"][0]["access"][0][
            "ambiguous_association"])
        host, = found["unresolved_identities"]["examples"]
        self.assertEqual((host["subject"], host["evidence"]["batch_id"], set(host["candidate_device_ids"])),
                         ({"kind": "host", "value": "lab-router"}, batch, {first, second}))
        # A conflict stays while one device is active, and is history once all are retired.
        for device in (first, second):
            self.update("retired", True, device=device)
        self.assertEqual(set(self.problems(self.health())), {"mac_conflicts", "unresolved_identities",
                                                           "unknown_coverage"})
        self.update("retired", True, device=old)
        self.assertNotIn("mac_conflicts", self.problems(self.health()))

    def test_host_interface_that_matches_another_device_is_unresolved(self):
        self.ping(18, [(MAC_B, IP_B)])
        self.ssh(19, interfaces=[("lo", ZERO_MAC, "127.0.0.1"), ("eth0", MAC_B, IP_B)])
        found = self.findings(self.health())["unresolved_identities"]
        item, = found["examples"]
        self.assertEqual((item["subject"], item["candidate_device_ids"], item["address_on_record"]),
                         ({"kind": "mac", "value": MAC_B}, [self.owner(MAC_B)], True))
        self.assertEqual(found["breakdown"]["ordinary_host_interface_count"], 1)

    def test_current_unresolved_matches_the_unresolved_view_for_any_application_order(self):
        for seed in range(6):
            with self.subTest(seed=seed):
                chance = random.Random(seed)
                policy = config.validate_policy(self.raw, self.home / f"order{seed}")
                other = replace(policy, home=self.home / f"order{seed}-other", database=policy.database)
                saved = []
                for number in range(1, 9):
                    reader = chance.choice((policy, policy, other))
                    pairs = {(chance.choice((MAC_A, PRIVATE_MAC, None)), chance.choice((IP_A, IP_B, IP_C)))
                             for _ in range(3)}
                    if chance.random() < .5:
                        batch = self.ping(number, sorted(pairs, key=str), apply=False, policy=reader)
                    else:
                        # A MAC on two names stays unresolved in this run only.
                        names = ("eth0", "eth0.1")[:chance.choice((1, 2))]
                        batch = self.passive(number, [(name, MAC_A, IP_A) for name in names], [
                            (mac or f"neighbor_{index}", address, "STALE")
                            for index, (mac, address) in enumerate(sorted(pairs, key=str))],
                            apply=False, policy=reader)
                    saved.append((batch, reader))
                chance.shuffle(saved)
                for batch, reader in saved[:-1]:
                    self.apply(batch, 10, reader)
                expected, latest, replaced = set(), set(), set()
                for item in self.read({"view": "unresolved"}, policy=policy)["evidence"]:
                    if item["identity_state"] not in UNRESOLVED_STATES:
                        continue
                    anchor = item["subject_anchor"]
                    if item["lineage"]:
                        replaced.add((item["lineage"]["batch_id"], anchor["value"]))
                        continue
                    latest.add((item["batch"]["id"], anchor["value"]))
                    own = item["evidence_kind"] == "local_interface"
                    expected.add((item["batch"]["local_policy_context"], "host" if own else anchor["kind"],
                                  "lab" if own else anchor["value"] if anchor["kind"] == "mac"
                                  else item["address"]))
                # A replaced record is still a problem only through newer evidence, which is counted itself.
                self.assertLessEqual(replaced, latest)
                found = self.findings(self.health(policy=policy, limit=100))["unresolved_identities"]
                kinds = {"address": "unresolved"}
                self.assertEqual({(item["local_policy_context"], kinds.get(item["subject"]["kind"],
                                                                           item["subject"]["kind"]),
                                   item["subject"]["value"]) for item in found["examples"]}, expected)
                self.assertEqual(found["count"], len(expected))

    def test_examples_are_limited_and_paged_but_counts_are_exact(self):
        self.ping(0, [(None, f"192.0.2.{host}") for host in range(1, 61)])
        for number in range(1, 5):
            core.create_device(self.store, f"Idle {number}", now=NOW)
        # Counting is not capped by the ceilings for one page or one batch.
        small = replace(self.policy, limits=replace(self.policy.limits, observations=10, result_count=7))
        first = self.health(policy=small)
        found = self.findings(first)["unresolved_identities"]
        self.assertEqual((found["count"], len(found["examples"]), found["omitted_count"], first["has_more"]),
                         (60, 5, 55, True))
        self.assertEqual(found["breakdown"]["stale_evidence_count"], 60)
        seen, offset, more = [], 0, True
        while more:
            page = self.read({"view": "health", "limit": 7, "offset": offset}, policy=small)
            item = self.findings(page)["unresolved_identities"]
            self.assertEqual(item["count"], 60)
            seen += [example["subject"]["value"] for example in item["examples"]]
            offset, more = offset + 7, page["has_more"]
        self.assertEqual((len(seen), len(set(seen))), (60, 60))
        for limits in ({"output_bytes": 4096}, {"operation_timeout_seconds": 0}):
            with self.subTest(limits=limits):
                bounded = replace(self.policy, limits=replace(self.policy.limits, **limits))
                self.assertTrue(self.read({"view": "health"}, policy=bounded)["error"].startswith(
                    "atlas state or bounds"))
        # One conflict with more records than the page says how many it leaves out.
        for index, value in enumerate(("one", "two", "three")):
            self.hostname(self.device, value, f"ssh:source{index}", 19)
        field, = self.findings(self.health(limit=2))["field_conflicts"]["examples"]
        self.assertEqual((len(field["evidence"]), field["omitted_evidence_count"]), (2, 1))

    def test_unsupported_filters_are_refused(self):
        for extra in ({"device_id": self.device}, {"batch_id": "x"}, {"since": stamp(0)}, {"summary": True}):
            with self.subTest(extra=extra):
                self.assertTrue(self.read({"view": "health", **extra})["error"].startswith("view: "))
        for extra in ({"limit": 0}, {"limit": 101}, {"offset": -1}):
            with self.subTest(extra=extra):
                self.assertIn("error", self.read({"view": "health", **extra}))
        code, refused = self.cli(["query", "--query-json", '{"view":"health","text":"x"}'])
        self.assertEqual((code, refused["applied"]), (2, False))
