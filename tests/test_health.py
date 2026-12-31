# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic "what needs attention?" answers through the real tool and CLI paths."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
import importlib
import json
import random
import sqlite3
from unittest.mock import patch

from helpers import load_package
from test_core import AtlasFixture, NOW

load_package()
batches = importlib.import_module("atlas_test_plugin.batches")
config = importlib.import_module("atlas_test_plugin.config")
core = importlib.import_module("atlas_test_plugin.core")
health = importlib.import_module("atlas_test_plugin.health")
query = importlib.import_module("atlas_test_plugin.query")
reconcile = importlib.import_module("atlas_test_plugin.reconcile")
storage = importlib.import_module("atlas_test_plugin.storage")
tools = importlib.import_module("atlas_test_plugin.tools")

MAC_A, MAC_B, MAC_C, MAC_D = (f"00:11:22:33:44:{suffix}" for suffix in ("0a", "0b", "0c", "0d"))
PRIVATE_MAC, OTHER_PRIVATE_MAC, ZERO_MAC = "02:00:5e:00:00:01", "02:00:5e:00:00:02", "00:00:00:00:00:00"
IP_A, IP_B, IP_C, IP_D = (f"192.0.2.{host}" for host in (10, 20, 30, 40))
IP_ONLY, IP_CACHED, IP_PHONE = (f"192.0.2.{host}" for host in (50, 60, 70))
SHARED = ("stale_devices", "address_conflicts", "field_conflicts", "mac_conflicts", "ssh_alias_conflicts",
          "unresolved_identities")
LOCAL = ("incomplete_coverage", "unknown_coverage", "unapplied_runs")
UNRESOLVED_STATES = {"reconciled_unresolved", "reconciled_conflicting", "subsequently_unresolved",
                     "subsequently_conflicting"}
FAILED = "atlas state or bounds: operation failed; check stored evidence and configured limits"
DATABASE_FAILED = "store: database operation failed; check availability and compatible schema"
INVALID_RECEIPT = "atlas state: the saved reconciliation receipt of batch_id {} is invalid; check that run"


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
                      self.probe(number, "ping_coverage", "ping_response", (
                          "exact_network", (options.get("policy") or self.policy).networks[0].cidr)))
        return self.save("ping", number, tuple(probes), **options)

    def passive(self, number, interfaces=(), neighbors=(), **options):
        """Store one passive run of (name, mac, address) interfaces and (label or mac, address, state) neighbors."""
        found = []
        for name, mac, address in interfaces:
            found += [self.sighting(number, mac, address), batches.Observation(
                "interface", batches.Anchor("mac", mac), "name", name, stamp(number))]
        cached = [self.sighting(number, *neighbor) for neighbor in neighbors]
        coverage = ("local_host", (options.get("policy") or self.policy).networks[0].cidr)
        return self.save("local_passive", number, (
            self.probe(number, "ip_addr", "local_interface", coverage, found),
            self.probe(number, "ip_neigh", "cached_neighbor", coverage, cached)), **options)

    def ssh(self, number, hostname="edge", interfaces=(), *, policy=None, **options):
        """Store one inspection. Without a hostname it has no record that ties the alias to a device."""
        policy = policy or self.policy
        anchor = batches.Anchor("alias", "lab-router", str(policy.home))
        found = [batches.Observation("device", anchor, field, value, stamp(number))
                 for field, value in (("ssh_alias", "lab-router"), ("hostname", hostname)) if hostname]
        for name, mac, address in interfaces:
            found += [batches.Observation("interface", batches.Anchor("mac", mac), "name", name, stamp(number)),
                      self.sighting(number, mac, address)]
        return self.save("ssh", number, (self.probe(
            number, "ssh_address", "ssh_response", ("exact_target", "lab-router"), found),),
            policy=policy, scope="lab-router", **options)

    def owner(self, mac, policy=None):
        with storage.Store(policy or self.policy) as store:
            return store.connection.execute(
                "SELECT device_id FROM interfaces WHERE mac_address=?", (mac,)).fetchone()[0]

    def conflicting(self, batch, policy=None):
        """Every (MAC, device) that the saved application of one run names as a conflict."""
        with storage.Store(policy or self.policy) as store:
            return {tuple(row) for row in store.connection.execute(
                "SELECT json_extract(o.subject_anchor,'$.value'),c.value FROM applications p "
                "JOIN json_each(p.result_json,'$.conflicting') e "
                "JOIN json_each(e.value,'$.candidate_device_ids') c "
                "JOIN observations o ON o.id=json_extract(e.value,'$.evidence_id') WHERE p.batch_id=?", (batch,))}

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

    def example(self, name, policy=None):
        """The only example of one finding."""
        example, = self.findings(self.health(policy=policy))[name]["examples"]
        return example

    def supporting(self, example, policy=None):
        """Follow every record that a conflict points to, and return them by evidence ID."""
        found = {}
        for record in example["supporting_records"]:
            answer = self.read(record["evidence_query"], policy=policy)
            self.assertNotIn("error", answer)
            self.assertEqual((record["evidence_query"]["device_id"], answer["observations"][-1]["id"]),
                             (record["device_id"], record["evidence_id"]))
            found[record["evidence_id"]] = {**answer["observations"][-1], "device_id": record["device_id"]}
        self.assertEqual(len(found), len(example["supporting_records"]))
        return found

    def limited(self, **limits):
        return replace(self.policy, limits=replace(self.policy.limits, **limits))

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
        records = self.supporting(shared)
        self.assertEqual(set(records), {item["evidence"]["id"] for item in shared["assignments"]})
        self.assertEqual({(item["device_id"], item["value"]["address"]) for item in records.values()},
                         {(ids["a"], IP_A), (ids["b"], IP_A)})

        field, = found["field_conflicts"]["examples"]
        self.assertEqual((field["device"]["device_id"], field["device"]["hostname"], field["field"]),
                         (ids["a"], None, "hostname"))
        self.assertEqual({(item["id"], item["value"], item["confidence"]) for item in field["evidence"]},
                         {(ids["one"], "one", "observed"), (ids["two"], "two", "observed")})
        self.assertEqual({key: item["value"] for key, item in self.supporting(field).items()},
                         {ids["one"]: "one", ids["two"]: "two"})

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

    def test_unapplied_latest_run_is_counted_once_beside_its_coverage_state(self):
        late = (self.probe(19, "ping_0", "ping_response", ("none", ""), (), "timeout", "deadline_exceeded"),)
        cases = (
            ("partial", "incomplete_coverage", lambda **options: self.ping(
                19, [(None, IP_ONLY)], failures=[("timeout", "deadline_exceeded")], **options)),
            ("failed", "incomplete_coverage", lambda **options: self.save("ping", 19, late, **options)),
            ("outdated", "unknown_coverage", lambda **options: self.ping(1, **options)),
            ("awaiting_reconciliation", None, lambda **options: self.ping(19, **options)))
        for state, finding, collect in cases:
            with self.subTest(state=state):
                policy = self.separate(state)
                policy = replace(policy, networks=(replace(policy.networks[0], passive=False),), ssh_enabled=False)
                # Neither an older unapplied run nor another profile's run is this scope's latest run.
                self.ping(0, policy=policy, apply=False)
                self.ping(19.5, policy=replace(policy, home=policy.home / "other-profile"), apply=False)
                batch = collect(policy=policy, apply=False)
                result = self.health(policy=policy)
                coverage = {finding: 1} if finding else {}
                self.assertEqual(self.problems(result), {**coverage, "unapplied_runs": 1})
                self.assertEqual(result["needs_attention"], [*coverage, "unapplied_runs"])
                self.assertEqual((self.states(result), result["collection"]["scope_count"]), ({state: 1}, 1))
                found = self.findings(result)
                unapplied, = found["unapplied_runs"]["examples"]
                self.assertEqual((unapplied["state"], unapplied["latest_run"]["batch_id"],
                                  unapplied["latest_run"]["applied"]), (state, batch, False))
                self.assertIn("not been reconciled", unapplied["reason"])
                self.assertEqual(self.read(unapplied["evidence_query"], policy=policy)["batch"]["id"], batch)
                for example in found[finding]["examples"] if finding else ():
                    self.assertNotIn("reconciled", example["reason"])
                    self.assertEqual({**example, "reason": unapplied["reason"]}, unapplied)
                self.assertEqual(result["shared_history"]["other_profile_runs"]["count"], 1)

                self.apply(batch, 19.5, policy)
                result = self.health(policy=policy)
                self.assertEqual({name: count for name, count in self.problems(result).items() if name in LOCAL},
                                 coverage)
                self.assertEqual(self.states(result), {state if finding else "current": 1})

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
        self.assertEqual({(item["device_id"], item["field"], item["value"]) for item in self.supporting(mac).values()},
                         {(device, "mac_address", MAC_A) for device in (first, second, old)})
        alias, = found["ssh_alias_conflicts"]["examples"]
        self.assertEqual((alias["alias"], alias["local_policy_context"],
                          {item["device_id"] for item in alias["devices"]}), ("lab-router", True, {first, second}))
        self.assertEqual({(item["device_id"], item["value"], item["confidence"])
                          for item in self.supporting(alias).values()},
                         {(device, "lab-router", "user_supplied") for device in (first, second)})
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

    def test_run_whose_interfaces_belong_to_several_devices_has_an_unresolved_host(self):
        self.ping(15, [(MAC_A, IP_A), (MAC_B, IP_B)])
        run = [("eth0", MAC_A, IP_A), ("tun0", PRIVATE_MAC, IP_PHONE)]
        self.passive(17, run)
        found = self.findings(self.health())["unresolved_identities"]
        self.assertEqual((found["count"], found["breakdown"]["ordinary_host_interface_count"]), (0, 1))

        # The same private interface, but now nothing says which of two devices has it.
        self.passive(18, [*run, ("eth1", MAC_B, IP_B)])
        saved = json.loads(self.store.connection.execute(
            "SELECT result_json FROM applications ORDER BY rowid DESC LIMIT 1").fetchone()[0])
        self.assertIn({"reason": "local_host_multiple_devices",
                       "candidate_device_ids": sorted((self.owner(MAC_A), self.owner(MAC_B)))}, saved["conflicting"])
        self.assertEqual({tuple(entry["candidate_device_ids"]) for entry in saved["unresolved"]}, {()})
        host = self.example("unresolved_identities")
        self.assertEqual((host["subject"], host["observation_count"], host["candidate_device_ids"]),
                         ({"kind": "host", "value": "lab"}, 2, []))
        self.assertIn("host it ran on", host["reason"])
        original, = self.read(host["evidence_query"])["evidence"]
        self.assertEqual((original["id"], original["identity_state"]),
                         (host["evidence"]["id"], "reconciled_unresolved"))

        # More private interfaces and a repeated run are more records of the one unresolved host.
        self.passive(19, [*run, ("eth1", MAC_B, IP_B), ("tun1", "02:00:5e:00:00:02", IP_CACHED)])
        found = self.findings(self.health())["unresolved_identities"]
        self.assertEqual((found["count"], found["examples"][0]["observation_count"],
                          found["breakdown"]["ordinary_host_interface_count"]), (1, 4, 0))

    def separate(self, name):
        """A policy with the same grants but its own profile and store."""
        return config.validate_policy(self.raw, self.home / name)

    def unidentified(self, policy=None):
        """The unresolved examples and the number of ordinary host interfaces."""
        found = self.findings(self.health(policy=policy, limit=100))["unresolved_identities"]
        return found["examples"], found["breakdown"]["ordinary_host_interface_count"]

    def test_later_run_that_identifies_the_host_explains_its_earlier_interfaces(self):
        # A laptop on private Wi-Fi only. The cached neighbor is another machine.
        first = self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)], [("neighbor_0", IP_CACHED, "STALE")])
        host, neighbor = self.unidentified()[0]
        self.assertEqual((host["subject"], host["observation_count"], neighbor["subject"]),
                         ({"kind": "host", "value": "lab"}, 2, {"kind": "address", "value": IP_CACHED}))
        # Now docked: a stable wired interface, and the private Wi-Fi MAC has changed.
        docked = self.passive(16, [("eth0", MAC_A, IP_A), ("wlan0", "02:00:5e:00:00:02", IP_B)], apply=False)
        self.assertEqual(self.unidentified()[0], [host, neighbor])
        self.apply(docked, 16)
        self.assertEqual(self.unidentified(), ([neighbor], 2))
        # The records keep their own saved outcome. Health links nothing.
        old = [item for item in self.read({"view": "unresolved", "batch_id": first})["evidence"]
               if item["evidence_kind"] == "local_interface"]
        self.assertEqual([(item["identity_state"], item["resolved_device_ids"], item["lineage"]) for item in old],
                         [("reconciled_unresolved", [], None)] * 2)

        # Undocked again. No later run says which host this is.
        undocked = self.passive(18, [("wlan0", "02:00:5e:00:00:03", IP_D)])
        examples, ordinary = self.unidentified()
        host = next(item for item in examples if item["subject"]["kind"] == "host")
        self.assertEqual((len(examples), host["observation_count"], host["evidence"]["batch_id"], ordinary),
                         (2, 2, undocked, 2))

    def test_backlog_reconciled_newest_first_still_identifies_the_earlier_host(self):
        first = self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)], apply=False)
        self.passive(16, [("eth0", MAC_A, IP_PHONE)])
        # The later run's device holds the address, so it is the only candidate.
        saved = self.apply(first, 17)["unresolved"]
        self.assertEqual({tuple(entry["candidate_device_ids"]) for entry in saved}, {(), (self.owner(MAC_A),)})
        self.assertEqual(self.unidentified(), ([], 1))

    def test_only_compatible_proof_of_the_same_scope_identifies_an_earlier_host(self):
        wired, second = ("eth0", MAC_A, IP_A), ("eth1", MAC_B, IP_B)

        def recorded(policy):
            with storage.Store(policy, writable=True) as store:
                device = core.create_device(store, "Phone", now=day(15))["device_id"]
                core.add_interface(store, device, "wlan0", PRIVATE_MAC, now=day(15))
        cases = {
            "control": lambda policy: self.passive(16, [wired], policy=policy),
            "unapplied": lambda policy: self.passive(16, [wired], policy=policy, apply=False),
            "earlier": lambda policy: self.passive(13, [wired], policy=policy),
            "other profile": lambda policy: self.passive(
                16, [wired], policy=replace(policy, home=policy.home / "other-profile")),
            "other network": lambda policy: self.passive(
                16, [wired], policy=replace(policy, networks=(replace(policy.networks[0], cidr="192.0.2.0/25"),))),
            "several devices": lambda policy: (
                self.ping(12, [(MAC_A, IP_A), (MAC_B, IP_B)], policy=policy),
                self.passive(16, [wired, second], policy=policy)),
            "later runs disagree": lambda policy: (
                self.passive(16, [wired], policy=policy), self.passive(17, [second], policy=policy)),
            "MAC recorded on another device": lambda policy: (
                recorded(policy), self.passive(16, [wired], policy=policy))}
        for name, later in cases.items():
            with self.subTest(case=name):
                policy = self.separate(name.replace(" ", "-"))
                self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)], policy=policy)
                later(policy)
                examples, ordinary = self.unidentified(policy)
                if name == "control":
                    self.assertEqual((examples, ordinary), ([], 1))
                    continue
                host, = examples
                self.assertEqual((host["subject"]["kind"], host["observation_count"], ordinary), ("host", 2, 0))

        # Another device held the address when the run was applied, so the run could be that device's.
        policy = self.separate("candidate")
        self.ping(13, [(MAC_D, IP_PHONE)], policy=policy)
        self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)], policy=policy)
        self.passive(16, [wired], policy=policy)
        (host,), ordinary = self.unidentified(policy)
        self.assertEqual((host["subject"]["kind"], len(host["candidate_device_ids"]), host["observation_count"],
                          ordinary), ("host", 1, 2, 0))

    def explained(self, item, policy=None):
        """Follow an example's query to its one record and return the record's MAC and run."""
        original, = self.read(item["evidence_query"], policy=policy)["evidence"]
        self.assertEqual(original["id"], item["evidence"]["id"])
        return original["subject_anchor"]["value"], original["batch"]["id"]

    def test_later_run_that_conflicts_with_itself_identifies_no_earlier_host(self):
        other = core.create_device(self.store, "Phone", now=day(12))["device_id"]
        core.add_interface(self.store, other, "wlan0", OTHER_PRIVATE_MAC, now=day(12))
        first = self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)])
        later = self.passive(16, [("eth0", MAC_A, IP_A), ("wlan1", OTHER_PRIVATE_MAC, IP_B)])
        self.assertNotEqual(self.owner(MAC_A), other)
        self.assertEqual((self.conflicting(first), self.conflicting(later)), (set(), {(OTHER_PRIVATE_MAC, other)}))
        examples, ordinary = self.unidentified()
        found = {item["subject"]["kind"]: item for item in examples}
        self.assertEqual((len(examples), set(found), ordinary), (2, {"host", "mac"}, 0))
        self.assertEqual((found["host"]["subject"]["value"], found["host"]["observation_count"],
                          found["host"]["candidate_device_ids"]), ("lab", 2, []))
        self.assertEqual((found["mac"]["subject"]["value"], found["mac"]["observation_count"],
                          found["mac"]["candidate_device_ids"]), (OTHER_PRIVATE_MAC, 2, [other]))
        self.assertEqual(self.explained(found["host"]), (PRIVATE_MAC, first))
        self.assertEqual(self.explained(found["mac"]), (OTHER_PRIVATE_MAC, later))

    def test_replaced_record_of_the_earlier_run_still_counts_against_a_later_host(self):
        self.ping(13, [(MAC_B, IP_PHONE)])
        first = self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE), ("wlan1", OTHER_PRIVATE_MAC, IP_C)])
        self.assertEqual(self.conflicting(first), {(PRIVATE_MAC, self.owner(MAC_B))})
        (host,), ordinary = self.unidentified()
        self.assertEqual((host["subject"]["kind"], host["observation_count"], ordinary), ("host", 4, 0))
        # The newer sighting replaces both records of the MAC, one of which named the other device.
        later = self.passive(16, [("eth0", MAC_A, IP_A), ("wlan0", PRIVATE_MAC, IP_D)])
        self.assertEqual(self.conflicting(later), set())
        (host,), ordinary = self.unidentified()
        self.assertEqual((host["subject"], host["observation_count"], host["candidate_device_ids"], ordinary),
                         ({"kind": "host", "value": "lab"}, 2, [], 1))
        self.assertEqual(self.explained(host), (OTHER_PRIVATE_MAC, first))

    def test_replaced_record_of_a_later_run_still_counts_against_its_host(self):
        # With and without its own stable interface, the middle run could be the other device's.
        for name, stable in (("attached", [("eth0", MAC_A, IP_A)]), ("unattached", [])):
            with self.subTest(middle=name):
                policy = self.separate(name)
                self.ping(13, [(MAC_B, IP_PHONE)], policy=policy)
                first = self.passive(14, [("wlan0", PRIVATE_MAC, IP_C)], policy=policy)
                middle = self.passive(16, [*stable, ("wlan1", OTHER_PRIVATE_MAC, IP_PHONE)], policy=policy)
                last = self.passive(18, [("eth0", MAC_A, IP_A), ("wlan1", OTHER_PRIVATE_MAC, IP_D)], policy=policy)
                self.assertEqual([self.conflicting(batch, policy) for batch in (first, middle, last)],
                                 [set(), {(OTHER_PRIVATE_MAC, self.owner(MAC_B, policy))}, set()])
                (host,), ordinary = self.unidentified(policy)
                self.assertEqual((host["subject"]["kind"], host["observation_count"], ordinary), ("host", 2, 1))
                self.assertEqual(self.explained(host, policy), (PRIVATE_MAC, first))

    def test_neutral_records_and_neighbors_do_not_contradict_a_later_host(self):
        other = core.create_device(self.store, "Phone", now=day(12))["device_id"]
        core.add_interface(self.store, other, "wlan0", OTHER_PRIVATE_MAC, now=day(12))
        # Neighbors are other machines, whatever device they match.
        neighbors = [(OTHER_PRIVATE_MAC, IP_B, "STALE"), (MAC_B, IP_C, "REACHABLE")]
        self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)], neighbors)
        later = self.passive(16, [
            ("eth0", MAC_A, IP_A), ("tun0", "02:00:5e:00:00:03", IP_D),
            # The only device that holds this address is the host itself.
            ("wlan0", "02:00:5e:00:00:04", IP_A)], neighbors)
        self.assertEqual(self.conflicting(later), {
            (OTHER_PRIVATE_MAC, other), ("02:00:5e:00:00:04", self.owner(MAC_A))})
        (neighbor,), ordinary = self.unidentified()
        self.assertEqual((neighbor["subject"], neighbor["candidate_device_ids"], neighbor["directly_observed"]),
                         ({"kind": "mac", "value": OTHER_PRIVATE_MAC}, [other], False))
        self.assertEqual(self.explained(neighbor), (OTHER_PRIVATE_MAC, later))
        # The old private MAC and two new ones.
        self.assertEqual(ordinary, 3)

    def shared_problems(self, policy=None):
        """Every shared finding with a count, so an extra or a hidden conflict shows."""
        return {name: count for name, count in self.problems(self.health(policy=policy)).items() if name in SHARED}

    def holding(self, mac, address, policy):
        """The one current assignment of an address to a MAC, and how many records are attached to it."""
        with storage.Store(policy) as store:
            (assignment, records), = store.connection.execute(
                "SELECT a.id,(SELECT COUNT(*) FROM observations o WHERE o.subject_kind='address' AND o.entity_id=a.id) "
                "FROM addresses a JOIN interfaces i ON i.id=a.interface_id "
                "WHERE i.mac_address=? AND a.address=? AND a.ended_at IS NULL", (mac, address)).fetchall()
        return assignment, records

    def end_holding(self, mac, address, policy):
        """An operator ends the one current assignment of an address to a MAC."""
        assignment, _ = self.holding(mac, address, policy)
        with storage.Store(policy, writable=True) as store:
            core.end_address(store, assignment, now=day(19))

    def on_network(self, policy, **changes):
        """The same profile and store, with a changed network name or CIDR."""
        return replace(policy, networks=(replace(policy.networks[0], **changes),))

    def test_other_current_holder_keeps_the_earlier_host_unresolved(self):
        def share_mac(policy, retired):
            with storage.Store(policy, writable=True) as store:
                device = core.create_device(store, "Second", now=day(17))["device_id"]
                core.add_interface(store, device, "eth0", MAC_A, now=day(17))
                store.connection.execute("UPDATE devices SET retired=? WHERE id=?", (retired, device))
        # case: (address that a ping records for B, whether before the earlier run is applied, other finding)
        cases = {
            "MAC of the later run": (None, False, {"mac_conflicts": 1}),
            "MAC of the later run, on a retired device": (None, False, {"mac_conflicts": 1}),
            "address of the later run": (IP_A, False, {"address_conflicts": 1}),
            "address of the earlier run, applied before it": (IP_PHONE, True, {}),
            "address of the earlier run, applied after it": (IP_PHONE, False, {})}
        for name, (address, before, conflicts) in cases.items():
            with self.subTest(case=name):
                policy = self.separate(name.replace(" ", "-").replace(",", ""))
                pinged = address and self.ping(13, [(MAC_B, address)], policy=policy, apply=False)
                if before:
                    self.apply(pinged, 13, policy)
                first = self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)], policy=policy)
                later = self.passive(16, [("eth0", MAC_A, IP_A)], policy=policy)
                if address and not before:
                    self.assertEqual(self.unidentified(policy), ([], 1))
                    self.apply(pinged, 17, policy)
                elif not address:
                    self.assertEqual(self.unidentified(policy), ([], 1))
                    share_mac(policy, "retired" in name)
                saved = {(PRIVATE_MAC, self.owner(MAC_B, policy))} if before else set()
                self.assertEqual((self.conflicting(first, policy), self.conflicting(later, policy)), (saved, set()))

                self.assertEqual(self.shared_problems(policy), {"unresolved_identities": 1, **conflicts})
                (host,), ordinary = self.unidentified(policy)
                self.assertEqual((host["subject"], host["observation_count"], ordinary),
                                 ({"kind": "host", "value": "lab"}, 2, 0))
                self.assertEqual(host["candidate_device_ids"], [device for _, device in saved])
                self.assertEqual(self.explained(host, policy), (PRIVATE_MAC, first))
                if address:
                    # An ended holding is history, but a candidate that was saved then stays evidence.
                    self.end_holding(MAC_B, address, policy)
                    self.assertEqual(self.shared_problems(policy), {"unresolved_identities": 1} if before else {})

    def test_holder_counts_only_with_evidence_from_the_scope_of_the_host(self):
        # case: (policy of the ping that records B, its network name, whether B then counts against A)
        cases = {
            "same scope": (lambda policy: policy, "lab", True),
            "other network name": (lambda policy: self.on_network(policy, name="guest"), "guest", False),
            "other CIDR": (lambda policy: self.on_network(policy, cidr="192.0.2.0/25"), "lab", False),
            "other profile": (lambda policy: replace(policy, home=policy.home / "other-profile"), "lab", False)}
        # The address is an own record of the earlier run or of the later one, where A holds it too.
        for address, reused in ((IP_PHONE, {}), (IP_A, {"address_conflicts": 1})):
            for name, (reader, scope, counts) in cases.items():
                with self.subTest(address=address, case=name):
                    policy = self.separate(f"{name}-{address}".replace(" ", "-"))
                    # B's evidence from the same scope at another address says nothing about this one.
                    self.ping(13, [(MAC_B, IP_B)], policy=policy)
                    first = self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)], policy=policy)
                    later = self.passive(16, [("eth0", MAC_A, IP_A)], policy=policy)
                    self.assertEqual((self.unidentified(policy), self.shared_problems(policy)), (([], 1), {}))

                    self.ping(17, [(MAC_B, address)], policy=reader(policy), scope=scope)
                    self.assertEqual((self.conflicting(first, policy), self.conflicting(later, policy)), (set(), set()))
                    unresolved = {"unresolved_identities": 1, **reused}
                    self.assertEqual(self.shared_problems(policy), unresolved if counts else reused)

                    # Evidence from both scopes on one assignment: one matching record is enough.
                    guest = self.on_network(policy, name="guest")
                    self.ping(18, [(MAC_B, address)], **(
                        {"policy": guest, "scope": "guest"} if counts else {"policy": policy}))
                    self.assertEqual(self.holding(MAC_B, address, policy)[1], 2)
                    self.assertEqual(self.shared_problems(policy), unresolved)
                    (host,), ordinary = self.unidentified(policy)
                    self.assertEqual((host["subject"], host["observation_count"], host["candidate_device_ids"],
                                      ordinary), ({"kind": "host", "value": "lab"}, 2, [], 0))
                    self.assertEqual(self.explained(host, policy), (PRIVATE_MAC, first))

                    # A new assignment does not inherit the evidence of the ended one.
                    self.end_holding(MAC_B, address, policy)
                    self.assertEqual((self.unidentified(policy), self.shared_problems(policy)), (([], 1), {}))
                    self.ping(19.5, [(MAC_B, address)], policy=guest, scope="guest")
                    self.assertEqual(self.holding(MAC_B, address, policy)[1], 1)
                    self.assertEqual((self.unidentified(policy), self.shared_problems(policy)), (([], 1), reused))

    def test_match_saved_from_another_network_stays_whatever_the_holder_check_says(self):
        # The same evidence in both orders. Reconciliation saves holders of any network, and only once.
        for before in (True, False):
            with self.subTest(recorded_before_the_earlier_run_was_applied=before):
                policy = self.separate(f"saved-{before}")
                guest = self.on_network(policy, name="guest")
                pinged = self.ping(13, [(MAC_B, IP_PHONE)], policy=guest, scope="guest", apply=False)
                first = self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)], policy=policy, apply=False)
                for batch, reader in ((pinged, guest), (first, policy))[::1 if before else -1]:
                    self.apply(batch, 15, reader)
                self.passive(16, [("eth0", MAC_A, IP_A)], policy=policy)
                saved = [self.owner(MAC_B, policy)] if before else []
                self.assertEqual(self.conflicting(first, policy), {(PRIVATE_MAC, device) for device in saved})
                for ended in (False, True):
                    if ended:
                        self.end_holding(MAC_B, IP_PHONE, policy)
                    self.assertEqual(self.shared_problems(policy), {"unresolved_identities": 1} if before else {})
                    self.assertEqual([item["candidate_device_ids"] for item in self.unidentified(policy)[0]],
                                     [saved] * before)

    def test_only_the_same_inspection_records_a_holder_against_an_inspected_host(self):
        docker = "172.17.0.1"

        def operator(policy):
            with storage.Store(policy, writable=True) as store:
                device = core.create_device(store, "Docker host", now=day(13))["device_id"]
                interface = core.add_interface(store, device, "docker0", MAC_B, now=day(13))
                core.add_address(store, interface, docker, 16, now=day(13))

        def reused_alias(policy):
            # The alias named B when it was inspected. Atlas has no command that forgets an alias.
            self.ssh(13, interfaces=[("docker0", MAC_B, docker)], policy=policy)
            with storage.Store(policy, writable=True) as store:
                store.connection.execute("DELETE FROM aliases")
        # case: (address of the earlier run, how B is recorded there, whether B then counts against A)
        cases = {
            # A ping says who has the address on that network, not on the networks of an inspected host.
            "ping of a network": (IP_PHONE, lambda policy: self.ping(13, [(MAC_B, IP_PHONE)], policy=policy), False),
            "operator, without a network": (docker, operator, False),
            "same alias of another profile": (docker, lambda policy: self.ssh(
                13, interfaces=[("docker0", MAC_B, docker)],
                policy=replace(policy, home=policy.home / "other-profile")), False),
            "same inspection": (docker, reused_alias, True)}
        for name, (address, record, counts) in cases.items():
            with self.subTest(case=name):
                policy = self.separate(name.replace(" ", "-").replace(",", ""))
                record(policy)
                first = self.ssh(14, None, [("wlan0", PRIVATE_MAC, address)], policy=policy)
                later = self.ssh(16, interfaces=[("eth0", MAC_A, IP_A)], policy=policy)
                self.assertNotEqual(self.owner(MAC_A, policy), self.owner(MAC_B, policy))
                # Reconciling an inspection saves no candidate for an address that another device holds.
                self.assertEqual((self.conflicting(first, policy), self.conflicting(later, policy)), (set(), set()))
                if counts:
                    self.assertEqual(self.shared_problems(policy), {"unresolved_identities": 1})
                    (host,), ordinary = self.unidentified(policy)
                    self.assertEqual((host["subject"], host["observation_count"], host["candidate_device_ids"],
                                      ordinary), ({"kind": "host", "value": "lab-router"}, 2, [], 0))
                    self.assertEqual(self.explained(host, policy), (PRIVATE_MAC, first))
                    self.end_holding(MAC_B, address, policy)
                self.assertEqual((self.unidentified(policy), self.shared_problems(policy)), (([], 1), {}))

    def test_current_holder_counts_for_replaced_records_of_applied_runs_in_the_same_scope(self):
        """A reused Wi-Fi address: B holds an address that only one middle run had."""
        cases = {
            "applied": (lambda policy: {}, 1),
            "unapplied": (lambda policy: {"apply": False}, 0),
            "other profile": (lambda policy: {"policy": replace(policy, home=policy.home / "other-profile")}, 0),
            "other network": (lambda policy: {"policy": replace(
                policy, networks=(replace(policy.networks[0], cidr="192.0.2.0/25"),))}, 0)}
        for name, (options, expected) in cases.items():
            with self.subTest(middle=name):
                policy = self.separate(name.replace(" ", "-"))
                first = self.passive(14, [("wlan0", PRIVATE_MAC, IP_C)], policy=policy)
                middle = self.passive(16, [("eth0", MAC_A, IP_A), ("wlan0", OTHER_PRIVATE_MAC, IP_PHONE)],
                                      **{"policy": policy, **options(policy)})
                last = self.passive(18, [("eth0", MAC_A, IP_A), ("wlan0", OTHER_PRIVATE_MAC, IP_D)], policy=policy)
                # On another network with the same CIDR it is another address.
                self.ping(18.5, [(MAC_B, IP_PHONE)], policy=self.on_network(policy, name="guest"), scope="guest")
                self.assertEqual(self.unidentified(policy)[0], [])
                self.ping(19, [(MAC_B, IP_PHONE)], policy=policy)
                saved = [self.conflicting(batch, policy) for batch in (first, middle, last)]
                self.assertEqual(saved, [set()] * 3)
                examples, _ = self.unidentified(policy)
                self.assertEqual([(item["subject"]["kind"], item["observation_count"]) for item in examples],
                                 [("host", 2)] * expected)
                for host in examples:
                    self.assertEqual(self.explained(host, policy), (PRIVATE_MAC, first))

    def test_current_holder_alone_identifies_no_host(self):
        self.passive(14, [("wlan0", PRIVATE_MAC, IP_PHONE)])
        self.passive(16, [("wlan0", OTHER_PRIVATE_MAC, IP_PHONE)])
        # One device holds the address of every run, but no run has an interface of that device.
        self.ping(17, [(MAC_A, IP_PHONE)])
        (host,), ordinary = self.unidentified()
        self.assertEqual((host["subject"]["kind"], host["observation_count"], ordinary), ("host", 4, 0))
        # Only an attached interface proves it. The same holder is then no conflict, nor is a neighbor's.
        self.ping(17.5, [(MAC_B, IP_B)])
        self.passive(18, [("eth0", MAC_A, IP_PHONE)], [(MAC_B, IP_B, "REACHABLE"), ("neighbor_0", IP_B, "STALE")])
        (neighbor,), ordinary = self.unidentified()
        self.assertEqual((neighbor["subject"], ordinary), ({"kind": "address", "value": IP_B}, 2))

    def test_holder_check_does_not_compare_every_run_with_every_record_of_the_holder(self):
        """A reused address: many runs of one host, and as many networks where another device has it."""
        self.ping(13, [(MAC_B, IP_PHONE)])
        assignment, _ = self.holding(MAC_B, IP_PHONE, self.policy)
        connection = self.store.connection

        def record(number, collector, network, kind, entity):
            batch, value = f"{collector}-{number}", storage.encode({"address": IP_PHONE, "prefix_length": 32})
            connection.execute("INSERT INTO batches VALUES (?,1,?,?,?,'network',?,'192.0.2.0/24',?,?,'complete')", (
                batch, collector, collector, str(self.policy.home), network, stamp(14), stamp(14)))
            connection.execute(
                "INSERT INTO observations(id,batch_id,subject_kind,subject_anchor,entity_id,field,value_json,source,"
                "confidence,observed_at,evidence_kind,qualified) VALUES (?,?,'address',?,?,'assignment',?,?,'observed',"
                "?,?,1)", (batch, batch, storage.encode({"kind": "mac", "value": PRIVATE_MAC, "policy_context": None}),
                           entity, value, collector, stamp(14), kind))
            unresolved = [{"evidence_id": batch, "candidate_device_ids": []}] if entity is None else []
            connection.execute("INSERT INTO applications VALUES (?,?,1,?,?)", (
                batch, batch, stamp(14), storage.encode({"unresolved": unresolved})))

        def work(numbers):
            """Hundreds of SQLite instructions for one read, after adding these runs."""
            with self.store.transaction():
                for number in numbers:
                    record(number, "local_passive", "lab", "local_interface", None)
                    record(number, "ping", f"network-{number}", "ping_response", assignment)
            ticks = []
            connection.set_progress_handler(lambda: ticks.append(None), 100)
            try:
                row, = connection.execute(health._UNRESOLVED).fetchall()
            finally:
                connection.set_progress_handler(None, 0)
            self.assertEqual((row["subject_type"], row["subject"]), ("host", "lab"))
            return len(ticks)
        # Twice the history is about twice the work, not four times.
        small, large = work(range(500)), work(range(500, 1000))
        self.assertLess(large, 3 * small)

    def test_later_run_does_not_hide_an_earlier_run_of_several_devices(self):
        self.ping(12, [(MAC_A, IP_A), (MAC_B, IP_B)])
        self.passive(14, [("eth0", MAC_A, IP_A), ("eth1", MAC_B, IP_B), ("tun0", PRIVATE_MAC, IP_PHONE)])
        self.passive(16, [("eth0", MAC_A, IP_A)])
        (host,), ordinary = self.unidentified()
        self.assertEqual((host["subject"]["kind"], host["observation_count"], ordinary), ("host", 2, 0))

    def test_run_that_reports_only_addresses_still_identifies_its_host(self):
        for number, macs, expected in ((18, (MAC_A,), (0, 1)), (19, (MAC_A, MAC_B), (1, 0))):
            with self.subTest(macs=macs):
                self.ping(number - 3, [(MAC_A, IP_A), (MAC_B, IP_B)])
                self.save("local_passive", number, (self.probe(
                    number, "ip_addr", "local_interface", ("local_host", "192.0.2.0/24"),
                    [self.sighting(number, mac, IP_C) for mac in (*macs, PRIVATE_MAC)]),))
                found = self.findings(self.health())["unresolved_identities"]
                # An address record alone also says which device the run's own interface belongs to.
                self.assertEqual((found["count"], found["breakdown"]["ordinary_host_interface_count"]), expected)

    def crowded(self):
        """Every conflict at once, on devices whose details do not fit one small page."""
        other = core.create_device(self.store, "Other", now=NOW)["device_id"]
        for device in (self.device, other):
            interface = core.add_interface(self.store, device, "eth0", MAC_C, now=NOW)
            core.add_address(self.store, interface, IP_C, 24, now=NOW)
            self.update("ssh_alias", "lab-router", device=device)
        # Of three records two agree, so showing the latest two would hide the disagreement.
        for source, value, number in (("ssh:one", "old", 1), ("ssh:two", "new", 2), ("ssh:three", "new", 3)):
            self.hostname(self.device, value, source, number)
        return other, self.ssh(18), self.ping(19, [(None, IP_C)], failures=[("timeout", "deadline_exceeded")])

    def test_advertised_queries_answer_within_the_limits_that_bound_the_examples(self):
        other, inspected, pinged = self.crowded()
        devices = {self.device, other}
        for count in (1, 2, 100):
            with self.subTest(result_count=count):
                policy = self.limited(result_count=count)
                result = self.health(policy=policy)
                self.assertEqual(self.problems(result), {
                    "stale_devices": 1, "address_conflicts": 1, "field_conflicts": 1, "mac_conflicts": 1,
                    "ssh_alias_conflicts": 1, "unresolved_identities": 2, "incomplete_coverage": 1,
                    "unknown_coverage": 1})
                found = self.findings(result)
                for name, items, omitted in (("address_conflicts", "assignments", "omitted_assignment_count"),
                                             ("mac_conflicts", "devices", "omitted_device_count"),
                                             ("ssh_alias_conflicts", "devices", "omitted_device_count")):
                    example, = found[name]["examples"]
                    self.assertEqual((len(example[items]), example[omitted]), (min(count, 2), 2 - min(count, 2)))
                    # Both sides of the conflict are within reach, even when only one is shown.
                    self.assertEqual({item["device_id"] for item in self.supporting(example, policy).values()}, devices)
                field, = found["field_conflicts"]["examples"]
                self.assertEqual((len(field["evidence"]), field["omitted_evidence_count"]),
                                 (min(count, 3), 3 - min(count, 3)))
                self.assertEqual({item["value"] for item in self.supporting(field, policy).values()}, {"old", "new"})
                stale, = found["stale_devices"]["examples"]
                self.assertEqual(self.read(stale["evidence_query"], policy=policy)["observations"][-1]["id"],
                                 stale["last_sighting"]["id"])
                run = self.read(found["incomplete_coverage"]["examples"][0]["evidence_query"], policy=policy)
                self.assertEqual((run["batch"]["id"], run["batch"]["probe_summary"]["outcome_counts"]["timeout"]),
                                 (pinged, 1))

        # The device details and the explanation still refuse rather than hide a record or candidate.
        tight = self.limited(result_count=1)
        for params in ({"device_id": self.device}, {"address": IP_C}, {"view": "unresolved", "batch_id": inspected}):
            self.assertIn("bounds", self.read(params, policy=tight)["error"])

    def test_unresolved_example_opens_its_run_when_its_candidates_exceed_the_limit(self):
        _, inspected, pinged = self.crowded()
        # At 2 both candidates fit, but the host's explanation also needs the three hostname records of one.
        for count, explainable in ((1, set()), (2, {"address"}), (3, {"address", "host"})):
            policy = self.limited(result_count=count)
            examples = []
            for offset in range(2):
                page = self.health(policy=policy, limit=1, offset=offset)
                found = self.findings(page)["unresolved_identities"]
                self.assertEqual((found["count"], found["omitted_count"]), (2, 1))
                examples += found["examples"]
            for item, batch in zip(sorted(examples, key=lambda item: item["subject"]["kind"], reverse=True),
                                   (inspected, pinged), strict=True):
                with self.subTest(result_count=count, subject=item["subject"]):
                    self.assertEqual((len(item["candidate_device_ids"]), item["omitted_candidate_count"]), (1, 1))
                    explained = {"view": "unresolved", "evidence_id": item["evidence"]["id"]}
                    answer = self.read(item["evidence_query"], policy=policy)
                    if item["subject"]["kind"] in explainable:
                        self.assertEqual(item["evidence_query"], explained)
                        self.assertIn("identification", answer)
                        self.assertEqual(len(answer["evidence"][0]["candidate_device_ids"]), 2)
                        continue
                    self.assertIn("bounds", self.read(explained, policy=policy)["error"])
                    records = item["observation_count"]
                    self.assertEqual((answer["batch"]["id"], answer["total_count"],
                                      answer["summary"]["current_unresolved_observation_count"]),
                                     (batch, records, records))
                    reason, = answer["summary"]["uncertainty"]["reasons"]
                    self.assertEqual(reason["conflicting_observation_count"], records)

    def test_cli_follows_the_same_queries_under_tight_limits(self):
        self.crowded()
        self.raw["limits"]["result_count"] = 1
        (self.home / "network-atlas" / "config.yaml").write_text(json.dumps(self.raw))
        code, result = self.cli(["query", "--query-json", '{"view":"health"}'])
        self.assertEqual((code, result), (0, self.health(policy=self.limited(result_count=1))))
        asked = []
        for item in self.findings(result).values():
            for example in item["examples"]:
                asked += [entry["evidence_query"] for entry in example.get("supporting_records", [example])]
        self.assertEqual(len(asked), 12)
        for params in asked:
            code, answer = self.cli(["query", "--query-json", json.dumps(params)])
            self.assertEqual((code, "error" in answer), (0, False), (params, answer))

    def test_no_query_is_advertised_when_the_limits_reach_no_answer(self):
        self.crowded()
        last = self.example("stale_devices")["evidence_query"]["offset"]
        self.assertGreater(last, 3)
        # A larger page still ends with the record. A smaller one would show only unrelated older records.
        reached = self.example("stale_devices", self.limited(page_offset=2))
        self.assertEqual((reached["evidence_query"]["limit"], reached["evidence_query"]["offset"]), (last - 1, 2))
        self.assertEqual(self.read(reached["evidence_query"])["observations"][-1]["id"], reached["last_sighting"]["id"])
        beyond = self.example("stale_devices", self.limited(page_offset=2, result_count=2))
        self.assertEqual((beyond["evidence_query"], beyond["last_sighting"]), (None, reached["last_sighting"]))
        # The summary of a run refuses more originals than limits.observations.
        self.ping(19.5, [(None, IP_ONLY), (None, IP_A)], failures=[("timeout", "deadline_exceeded")])
        self.assertIsNotNone(self.example("incomplete_coverage", self.limited(observations=2))["evidence_query"])
        run = self.example("incomplete_coverage", self.limited(observations=1))
        self.assertEqual((run["evidence_query"], run["shortfalls"][0]["check_count"]), (None, 1))

    def offered(self, result):
        """Every (example, evidence_query) of a report, including the null ones."""
        examples = [example for item in self.findings(result).values() for example in item["examples"]]
        examples += result["shared_history"]["other_profile_runs"]["examples"]
        return [(entry, entry["evidence_query"]) for example in examples
                for entry in example.get("supporting_records", [example])]

    def test_history_page_over_the_byte_limit_is_not_offered(self):
        # Superseded, but still in the history. Escaped, it is larger than the whole response may be.
        self.update("description", "\u00e9" * 4096, now=day(1))
        self.update("description", "Short", now=day(2))
        other = core.create_device(self.store, "Other", now=NOW)["device_id"]
        for device in (self.device, other):
            core.add_interface(self.store, device, "eth0", MAC_A, now=day(3))
        cited = {item["device_id"]: item["evidence_id"] for item in self.example("mac_conflicts")["supporting_records"]}
        for limits, reached in (({"output_bytes": 12000, "page_offset": 1}, False),
                                ({"output_bytes": 12000}, True), ({"page_offset": 1}, True)):
            with self.subTest(limits=limits):
                policy = self.limited(**limits)
                example = self.example("mac_conflicts", policy)
                records = {item["device_id"]: item for item in example["supporting_records"]}
                self.assertEqual({device: item["evidence_id"] for device, item in records.items()}, cited)
                self.assertEqual({device: item["evidence_query"] is not None for device, item in records.items()},
                                 {self.device: reached, other: True})
                for device, item in records.items():
                    if item["evidence_query"]:
                        page = self.read(item["evidence_query"], policy=policy)
                        self.assertEqual(page["observations"][-1]["id"], cited[device])
        # The withheld page is exactly the one that refuses.
        wide = records[self.device]["evidence_query"]
        self.assertEqual(wide["offset"], 1)
        refused = self.read(wide, policy=self.limited(output_bytes=12000, page_offset=1))
        self.assertIn("bounds", refused["error"])

    def test_run_summary_with_too_many_candidates_is_not_offered(self):
        _, _, pinged = self.crowded()
        summary = {"view": "unresolved", "batch_id": pinged, "summary": True}
        for observations, reached in ((1, False), (2, True)):
            with self.subTest(observations=observations):
                policy = self.limited(result_count=1, observations=observations)
                found = self.findings(self.health(policy=policy, limit=1, offset=0))
                run, = found["incomplete_coverage"]["examples"]
                self.assertEqual((run["latest_run"]["batch_id"], run["evidence_query"]),
                                 (pinged, summary if reached else None))
                # The run has one original record, but two devices hold its address.
                self.assertEqual("error" in self.read(summary, policy=policy), not reached)
                address = next(item for offset in range(2) for item in self.findings(
                    self.health(policy=policy, offset=offset))["unresolved_identities"]["examples"]
                    if item["subject"]["kind"] == "address")
                self.assertEqual((address["evidence"]["batch_id"], address["omitted_candidate_count"]), (pinged, 1))
                self.assertEqual(address["evidence_query"], {**summary, "address": IP_C} if reached else None)
                self.assertEqual("error" in self.read({**summary, "address": IP_C}, policy=policy), not reached)

    def test_run_summary_that_needs_an_oversized_later_receipt_is_not_offered(self):
        pinged = self.ping(18, [(PRIVATE_MAC, IP_PHONE)], failures=[("timeout", "deadline_exceeded")])
        summary = {"view": "unresolved", "batch_id": pinged, "summary": True}
        tight = self.limited(output_bytes=12000)
        self.assertEqual(self.findings(self.health(policy=tight, limit=1))["incomplete_coverage"]["examples"][0]
                         ["evidence_query"], summary)
        # The later sighting of the same MAC is saved in a receipt with many other entries.
        self.passive(19, neighbors=[(PRIVATE_MAC, IP_PHONE, "STALE")] + [
            (f"neighbor_{host}", f"192.0.2.{host}", "STALE") for host in range(100, 200)])
        for policy, query_ in ((tight, None), (self.policy, summary)):
            with self.subTest(output_bytes=policy.limits.output_bytes):
                run, = self.findings(self.health(policy=policy, limit=1))["incomplete_coverage"]["examples"]
                self.assertEqual((run["latest_run"]["batch_id"], run["evidence_query"]), (pinged, query_))
                self.assertEqual("error" in self.read(summary, policy=policy), query_ is None)

    def test_every_offered_query_answers_under_the_limits_of_its_report(self):
        self.crowded()
        self.update("description", "\u00e9" * 4096, now=day(1))
        other = replace(self.policy, home=self.home / "other-profile")
        self.ping(19, [(None, IP_C), (None, IP_ONLY)], policy=other)
        self.passive(19, neighbors=[(PRIVATE_MAC, IP_PHONE, "STALE")], policy=other, apply=False)
        outcomes = set()
        for limits in ({}, {"output_bytes": 24000}, {"output_bytes": 24000, "page_offset": 0}, {"observations": 1},
                       {"observations": 2, "result_count": 1},
                       {"observations": 1, "result_count": 2, "page_offset": 2}):
            with self.subTest(limits=limits):
                policy = self.limited(**limits)
                for example, params in self.offered(self.health(policy=policy, limit=1)):
                    outcomes.add(params is not None)
                    if params is not None:
                        self.assertNotIn("error", self.read(params, policy=policy), (params, example))
                    else:
                        # Whatever the limits withhold, the record or run is still named.
                        self.assertTrue(any(example.get(key) for key in (
                            "evidence_id", "evidence", "batch_id", "latest_run", "last_sighting")), example)
        self.assertEqual(outcomes, {True, False})

    def test_only_an_exceeded_limit_withholds_a_query(self):
        self.ping(19, failures=[("timeout", "deadline_exceeded")])
        self.assertIsNotNone(self.example("incomplete_coverage")["evidence_query"])
        errors = importlib.import_module("atlas_test_plugin.errors")
        with patch.object(health, "read_evidence", side_effect=errors.BoundsError("synthetic")):
            self.assertIsNone(self.example("incomplete_coverage")["evidence_query"])
        for error in (ValueError("operation deadline during persistence"), ValueError("invalid stored application"),
                      errors.StoreError("synthetic"), sqlite3.OperationalError("interrupted")):
            with self.subTest(error=error), patch.object(health, "read_evidence", side_effect=error):
                self.assertEqual(set(self.read({"view": "health"})), {"error", "applied"})

    def forge(self, batch, result):
        """Save an application receipt that reconciliation did not write; text is saved as it is."""
        with self.store.transaction():
            self.store.connection.execute("INSERT INTO applications VALUES (?,?,?,?,?)", (
                storage.identifier(), batch, 1, stamp(19),
                result if isinstance(result, str) else storage.encode(result)))

    def entry(self, batch, **changes):
        """A valid saved entry for the first record of a run, with some fields changed."""
        record, = self.store.connection.execute(
            "SELECT id FROM observations WHERE batch_id=? AND entity_id IS NULL ORDER BY rowid LIMIT 1",
            (batch,)).fetchone()
        return {"evidence_id": record, "reason": "no_unique_stable_interface", "candidate_device_ids": [], **changes}

    def refused(self, params, error, policy=None):
        """The whole public answer: the error and nothing else, such as a stored value or a path."""
        self.assertEqual(self.read(params, policy=policy), {"error": error, "applied": False})

    def test_invalid_saved_receipt_fails_the_report_and_names_its_run(self):
        entries = {
            "valid": lambda batch: self.entry(batch),
            "reason type": lambda batch: self.entry(batch, reason=5),
            "candidate type": lambda batch: self.entry(batch, candidate_device_ids=[["secret"]]),
            "candidates text": lambda batch: self.entry(batch, candidate_device_ids="secret"),
            "candidates number": lambda batch: self.entry(batch, candidate_device_ids=5),
            "candidates object": lambda batch: self.entry(batch, candidate_device_ids={"secret": "secret"}),
            "entry text": lambda batch: "secret"}
        for collector in ("ping", "local_passive"):
            for name, entry in entries.items():
                with self.subTest(collector=collector, receipt=name):
                    self.store.connection.close()
                    self.policy = self.separate(f"{collector}-{name}".replace(" ", "-"))
                    self.store = storage.Store(self.policy, writable=True)
                    self.addCleanup(self.store.__exit__)
                    # A healthy run beside it, which must not be blamed.
                    self.ping(17, [(None, IP_CACHED)])
                    batch = (self.ping(18, [(PRIVATE_MAC, IP_PHONE)], apply=False) if collector == "ping"
                             else self.passive(18, [("wlan0", PRIVATE_MAC, IP_PHONE)], apply=False))
                    self.forge(batch, {"unresolved": [entry(batch)]})
                    if name == "valid":
                        self.assertEqual(self.shared_problems(), {"unresolved_identities": 2})
                    else:
                        self.refused({"view": "health"}, INVALID_RECEIPT.format(batch))

    def test_receipt_that_is_not_json_is_named_by_tool_and_cli(self):
        self.ping(17, [(None, IP_ONLY)])
        batch = self.ping(18, [(PRIVATE_MAC, IP_PHONE)], apply=False)
        self.forge(batch, '{"secret')
        self.refused({"view": "health"}, INVALID_RECEIPT.format(batch))
        self.assertEqual(self.cli(["query", "--query-json", '{"view":"health"}']),
                         (2, {"error": INVALID_RECEIPT.format(batch), "applied": False}))

    def test_invalid_later_receipt_reached_through_lineage_is_named_instead_of_the_shown_run(self):
        shown = self.ping(18, [(PRIVATE_MAC, IP_PHONE)], failures=[("timeout", "deadline_exceeded")])
        later = self.passive(19, neighbors=[(PRIVATE_MAC, IP_PHONE, "STALE")], apply=False)
        run = self.example("incomplete_coverage")
        self.assertEqual(run["latest_run"]["batch_id"], shown)
        self.forge(later, {"unresolved": [], "conflicting": [{"reason": 5}]})
        # The shown run's own receipt is valid. Only the summary's lineage reads the later one.
        for params in ({"view": "health"}, run["evidence_query"], {"view": "unresolved", "batch_id": shown}):
            self.refused(params, INVALID_RECEIPT.format(later))

    def test_failure_that_no_valid_run_id_explains_keeps_the_general_error(self):
        batch = self.ping(18, [(PRIVATE_MAC, IP_PHONE)], apply=False)
        # A run ID that Atlas did not generate is not repeated.
        with self.store.transaction():
            self.store.connection.execute(
                "INSERT INTO batches SELECT '/secret; x',schema_version,collector,source,policy_context,scope_kind,"
                "scope_name,scope_value,started_at,ended_at,completion FROM batches WHERE id=?", (batch,))
        self.assertEqual(self.shared_problems(), {})
        with patch.object(health, "_UNRESOLVED", "SELECT * FROM missing"):
            self.refused({"view": "health"}, DATABASE_FAILED)
        self.forge("/secret; x", {"unresolved": ["secret"]})
        self.refused({"view": "health"}, FAILED)

    def test_expired_deadline_blames_no_receipt(self):
        batch = self.ping(18, [(PRIVATE_MAC, IP_PHONE)], apply=False)
        self.forge(batch, {"unresolved": ["secret"]})
        endless = "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n) SELECT MAX(x) FROM n"
        with patch.object(health, "_UNRESOLVED", endless):
            self.refused({"view": "health"}, DATABASE_FAILED, self.limited(operation_timeout_seconds=1))

    def test_device_history_lists_every_kind_of_attached_record(self):
        anchor = batches.Anchor("alias", "lab-router", str(self.policy.home))
        route = {"dst": "default", "gateway": IP_B, "dev": "eth0", "type": "unicast", "table": "main", "metric": 0,
                 "unsupported": 0}
        neighbor = {"dst": IP_B, "lladdr": MAC_B, "dev": "eth0", "state": "REACHABLE"}
        inventory = [batches.Observation("device", anchor, "ssh_alias", "lab-router", stamp(1)),
                     batches.Observation("interface", batches.Anchor("mac", MAC_A), "name", "eth0", stamp(1)),
                     self.sighting(1, MAC_A, IP_A)]
        self.save("ssh", 1, tuple(
            self.probe(1, name, "ssh_response", ("exact_target", "lab-router"), found) for name, found in (
                ("ssh_address", inventory),
                ("ssh_route", [batches.Observation("route", anchor, "configuration", tuple(route.items()), stamp(1))]),
                ("ssh_neigh", [batches.Observation("neighbor", anchor, "cache", tuple(neighbor.items()), stamp(1))]))),
            scope="lab-router")
        host = self.owner(MAC_A)
        self.update("relationship", {"target_device": host, "relationship_type": "hosted_on"})
        kinds = {row["id"]: row["subject_kind"] for row in self.store.connection.execute(
            "SELECT id,subject_kind FROM observations WHERE entity_id IS NOT NULL")}
        listed = {device: {item["id"] for item in self.read({"view": "history", "device_id": device})["observations"]}
                  for device in (self.device, host)}
        self.assertEqual({kinds[key] for key in listed[host]},
                         {"device", "interface", "address", "route", "neighbor", "relationship"})
        self.assertEqual(listed[host] | listed[self.device], set(kinds))
        self.assertEqual({kinds[key] for key in listed[self.device]}, {"device", "relationship"})

    def test_current_unresolved_matches_the_unresolved_view_for_any_application_order(self):
        for seed in range(6):
            with self.subTest(seed=seed):
                chance = random.Random(seed)
                policy = config.validate_policy(self.raw, self.home / f"order{seed}")
                other = replace(policy, home=self.home / f"order{seed}-other", database=policy.database)
                saved, identifying, collected = [], set(), {}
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
                        if len(names) == 1:
                            identifying.add(batch)
                    collected[batch] = (reader is policy, number)
                    saved.append((batch, reader))
                chance.shuffle(saved)
                for batch, reader in saved[:-1]:
                    self.apply(batch, 10, reader)
                hosts = [collected[batch] for batch, _ in saved[:-1] if batch in identifying]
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
                    context, number = collected[item["batch"]["id"]]
                    if own and any(local == context and later > number for local, later in hosts):
                        # A later run names the host, even if that run was applied first.
                        continue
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
