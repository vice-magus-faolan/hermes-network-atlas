# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic window comparisons through the real tool and CLI query paths."""
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import replace
from datetime import timedelta
import importlib
import json
from unittest.mock import patch

from helpers import load_package
from test_core import AtlasFixture, NOW

load_package()
batches = importlib.import_module("atlas_test_plugin.batches")
changes = importlib.import_module("atlas_test_plugin.changes")
config = importlib.import_module("atlas_test_plugin.config")
core = importlib.import_module("atlas_test_plugin.core")
query = importlib.import_module("atlas_test_plugin.query")
reconcile = importlib.import_module("atlas_test_plugin.reconcile")
storage = importlib.import_module("atlas_test_plugin.storage")
tools = importlib.import_module("atlas_test_plugin.tools")

MAC_A, MAC_B, MAC_C, MAC_D = (f"00:11:22:33:44:{suffix}" for suffix in ("0a", "0b", "0c", "0d"))
IP_A, IP_B, IP_C, IP_NEW = ("192.0.2.10", "192.0.2.20", "192.0.2.30", "192.0.2.21")


def day(number):
    return NOW + timedelta(days=number)


class ChangeReportTests(AtlasFixture):
    def ping(self, number, replies, *, partial=False, apply=True, started=None, policy=None):
        """Store one synthetic ping run; a None MAC is an unidentified reply."""
        policy = policy or self.policy
        at, start = storage.timestamp(day(number)), storage.timestamp(day(number if started is None else started))
        scope = policy.networks[0].cidr
        found = tuple(batches.Observation(
            "address", batches.Anchor("mac", mac) if mac else batches.Anchor("unresolved", "ip_only"), "assignment",
            (("address", address), ("prefix_length", 32)), at) for mac, address in replies)
        probes = (batches.Probe("ping_0", "success", start, at, "exact_network", scope, "ping_response",
                                observations=found),)
        if partial:
            probes += (batches.Probe("ping_1", "timeout", start, at, "none", "", "none", "timeout"),)
        with storage.Store(policy, writable=True) as store:
            batch = batches.store_batch(store, "ping", "lab", start, at, "partial" if partial else "complete", probes)
        if apply:
            self.apply(batch, number, policy)
        return batch

    def ssh(self, number, hostname):
        """Store and apply one synthetic inspection of the authorized alias."""
        at, anchor = storage.timestamp(day(number)), batches.Anchor("alias", "lab-router", str(self.home))
        found = tuple(batches.Observation("device", anchor, field, value, at)
                      for field, value in (("ssh_alias", "lab-router"), ("hostname", hostname)))
        batch = batches.store_batch(self.store, "ssh", "lab-router", at, at, "complete", (batches.Probe(
            "ssh_hostname", "success", at, at, "exact_target", "lab-router", "ssh_response", observations=found),))
        return self.apply(batch, number)

    def apply(self, batch, number, policy=None):
        return reconcile.reconcile(policy or self.policy, {"batch_id": batch}, now=day(number))

    def owner(self, mac):
        return self.store.connection.execute(
            "SELECT device_id FROM interfaces WHERE mac_address=?", (mac,)).fetchone()[0]

    def hostname(self, device, value, number):
        return core.record_direct_fact(self.store, "device", device, "hostname", value, "ssh:lab-router",
                                       "ssh_response", now=day(number))

    def report(self, since, until, *, policy=None, **page):
        """Read through the registered tool handler, proving no store change or transport."""
        params = {"view": "changes", "since": storage.timestamp(day(since)),
                  "until": storage.timestamp(day(until)), **page}
        before = list(self.store.connection.iterdump())
        with patch("subprocess.Popen") as spawn, patch("socket.socket") as socket:
            result = json.loads(tools.Handlers(lambda: policy or self.policy).query(params))
        spawn.assert_not_called()
        socket.assert_not_called()
        self.assertEqual(list(self.store.connection.iterdump()), before)
        self.assertNotIn("error", result)
        return result

    def keys(self, result):
        return [(item["category"], item["device_id"], item.get("field", item["change"])) for item in result["changes"]]

    def entry(self, result, category, device, field=None):
        matches = [item for item in result["changes"] if item["category"] == category and item["device_id"] == device
                   and (field is None or item["field"] == field)]
        self.assertEqual(len(matches), 1)
        return matches[0]

    def week(self):
        """Baseline A, B, C; later A unchanged on ping, B moved, C silent, D new at B's old address."""
        baseline = self.ping(0, [(MAC_A, IP_A), (MAC_B, IP_B), (MAC_C, IP_C)])
        a, b, c = (self.owner(mac) for mac in (MAC_A, MAC_B, MAC_C))
        old = self.hostname(a, "old-name", 0)
        self.hostname(b, "steady", 0)
        later = self.ping(5, [(MAC_A, IP_A), (MAC_B, IP_NEW), (MAC_D, IP_B)])
        new = self.hostname(a, "new-name", 5)
        self.hostname(b, "steady", 5)
        self.update("os", "Guessed OS", operator=False, device=a, now=day(5))
        self.update("relationship", {"target_device": b, "relationship_type": "hosted_on"}, device=a, now=day(5))
        return {"a": a, "b": b, "c": c, "d": self.owner(MAC_D), "baseline": baseline, "later": later,
                "old": old, "new": new}

    def test_week_reports_each_change_once_with_before_after_and_evidence(self):
        ids = self.week()
        result = self.report(2, 7)
        self.assertEqual(result["window"], {"since": storage.timestamp(day(2)), "until": storage.timestamp(day(7))})
        self.assertEqual(result["baseline"]["status"], "available")
        # A's repeated address and B's repeated hostname are not changes.
        self.assertEqual(set(self.keys(result)), {
            ("device_presence", ids["d"], "newly_observed"), ("not_observed", ids["c"], "not_observed_in_this_run"),
            ("device_fact", ids["a"], "hostname"), ("device_fact", ids["a"], "os"),
            ("address", ids["b"], "assignment"), ("relationship", ids["a"], "relationship")})
        self.assertEqual(result["total_count"], 6)

        renamed = self.entry(result, "device_fact", ids["a"], "hostname")
        self.assertEqual([(item["id"], item["value"], item["observed_at"], item["confidence"], item["qualified"])
                          for item in renamed["before"] + renamed["after"]],
                         [(ids["old"], "old-name", storage.timestamp(day(0)), "observed", True),
                          (ids["new"], "new-name", storage.timestamp(day(5)), "observed", True)])
        guess = self.entry(result, "device_fact", ids["a"], "os")
        self.assertEqual((guess["change"], guess["before"]), ("first_recorded", []))
        self.assertEqual((guess["after"][0]["confidence"], guess["after"][0]["qualified"]), ("inferred", False))
        moved = self.entry(result, "address", ids["b"])
        self.assertEqual([item["value"]["address"] for item in moved["before"]], [IP_B])
        self.assertEqual([item["value"]["address"] for item in moved["after"]], [IP_NEW, IP_B])
        edge = self.entry(result, "relationship", ids["a"])["after"][0]
        self.assertEqual((edge["value"]["target_device"], edge["confidence"]), (ids["b"], "user_supplied"))

        # The reused address is named on both devices, but D stays its own device.
        added = self.entry(result, "device_presence", ids["d"])
        self.assertNotIn(ids["d"], (ids["a"], ids["b"], ids["c"]))
        self.assertEqual([(item["value"]["address"], item["also_recorded_on_device_ids"])
                          for item in added["addresses"]], [(IP_B, [ids["b"]])])
        self.assertEqual((added["after"][0]["batch_id"], added["comparable_baseline_run_id"]),
                         (ids["later"], ids["baseline"]))

        missing = self.entry(result, "not_observed", ids["c"])
        self.assertEqual((missing["run"]["batch_id"], missing["baseline_run"]["batch_id"], missing["baseline_basis"]),
                         (ids["later"], ids["baseline"], "device_identified"))
        event = self.store.connection.execute(
            "SELECT * FROM audit_events WHERE id=?", (missing["event_id"],)).fetchone()
        self.assertEqual((event["action"], event["entity_id"], event["batch_id"]),
                         ("not_observed", ids["c"], ids["later"]))
        self.assertIn("not proof of an outage", missing["meaning"])
        self.assertFalse(missing["latest_direct_evidence"]["evidence_in_window"])

    def test_pages_are_stable_and_cli_matches_the_tool(self):
        self.week()
        full = self.report(2, 7)
        self.assertEqual(self.report(2, 7), full)
        params = {"view": "changes", **full["window"]}
        self.assertEqual(self.cli(["query", "--query-json", json.dumps(params)]), (0, full))
        page, seen = self.report(2, 7, limit=1), []
        while True:
            self.assertLessEqual(len(page["changes"]), 1)
            self.assertEqual((page["total_count"], page["window"]), (full["total_count"], full["window"]))
            seen += self.keys(page)
            if page["next_query"] is None:
                break
            page = json.loads(tools.Handlers(lambda: self.policy).query(page["next_query"]))
        self.assertFalse(page["has_more"])
        self.assertEqual(seen, self.keys(full))
        moved = next(item for item in self.report(2, 7, limit=1, offset=4)["changes"])
        self.assertEqual((moved["category"], len(moved["after"]), moved["after_omitted_count"]), ("address", 1, 1))

    def test_absence_needs_a_comparable_complete_applied_run(self):
        self.ping(0, [(MAC_A, IP_A), (MAC_C, IP_C)])
        self.ping(2, [(MAC_A, IP_A)], partial=True)
        pending = self.ping(4, [(MAC_A, IP_A), (MAC_D, IP_B)], apply=False)
        complete = self.ping(6, [(MAC_A, IP_A)])
        self.ping(9, [(MAC_A, IP_A)], started=8)
        silent = self.owner(MAC_C)
        for since, until, comparison, count in (
                (1, 3, "no_usable_window_run", "incomplete_count"), (2.5, 3.5, "not_checked_in_window", None),
                (3, 5, "no_usable_window_run", "unapplied_count"), (8.5, 10, "no_usable_window_run", "crossing_count"),
                (-1, 1, "no_usable_baseline_run", None)):
            with self.subTest(since=since, until=until):
                result = self.report(since, until)
                self.assertEqual([scope["comparison"] for scope in result["coverage"]], [comparison])
                self.assertEqual(result["change_counts"]["not_observed"], 0)
                if count:
                    self.assertEqual(result["coverage"][0]["window"][count], 1)
        result = self.report(5, 7)
        self.assertEqual(self.keys(result), [("not_observed", silent, "not_observed_in_this_run")])
        self.assertEqual(result["changes"][0]["run"]["batch_id"], complete)

        # Applied late, day 4 evidence belongs to day 4: baseline for (5, 8], new for (3, 8].
        self.apply(pending, 7)
        late = self.report(5, 8)
        self.assertEqual(late["change_counts"]["device_presence"], 0)
        self.assertEqual(late["coverage"][0]["baseline"]["late_applied_count"], 1)
        self.assertEqual(self.report(3, 5)["change_counts"]["device_presence"], 0)
        self.assertIn(("device_presence", self.owner(MAC_D), "newly_observed"), self.keys(self.report(3, 8)))

    def test_changed_scope_and_missing_baseline_sighting_are_not_absence(self):
        self.ping(0, [(MAC_A, IP_A), (MAC_C, IP_C)])
        self.raw["networks"]["lab"]["cidr"] = "192.0.2.0/25"
        narrowed = config.validate_policy(self.raw, self.home)
        self.ping(5, [(MAC_A, IP_A)], policy=narrowed)
        result = self.report(2, 7)
        self.assertEqual({scope["scope_value"]: scope["comparison"] for scope in result["coverage"]},
                         {"192.0.2.0/24": "not_checked_in_window", "192.0.2.0/25": "no_usable_baseline_run"})
        self.assertEqual(result["total_count"], 0)
        # Day 5 is now a comparable baseline, but it never sighted C.
        self.ping(8, [(MAC_A, IP_A)], policy=narrowed)
        result = self.report(7, 9)
        self.assertEqual(result["total_count"], 0)
        self.assertEqual({scope["scope_value"]: scope["not_observed_without_baseline_sighting"]
                          for scope in result["coverage"]}, {"192.0.2.0/24": 0, "192.0.2.0/25": 1})

    def test_unidentified_baseline_reply_is_labelled_not_identified(self):
        self.ping(0, [(MAC_C, IP_C)])
        baseline = self.ping(1, [(None, IP_C)])
        self.ping(5, [])
        missing = self.entry(self.report(2, 7), "not_observed", self.owner(MAC_C))
        self.assertEqual((missing["baseline_basis"], missing["before"][0]["batch_id"]),
                         ("address_reply_only", baseline))

    def end(self, mac, address, number):
        """End one device's assignment as the operator would."""
        row = self.store.connection.execute(
            "SELECT a.id FROM addresses a JOIN interfaces i ON i.id=a.interface_id "
            "WHERE i.mac_address=? AND a.address=? AND a.ended_at IS NULL", (mac, address)).fetchone()
        core.end_address(self.store, row["id"], now=day(number))

    def test_reply_at_an_already_ended_address_is_not_a_baseline_sighting(self):
        self.ping(-4, [(MAC_C, IP_C)])
        self.ping(-3, [(MAC_C, "192.0.2.31")])
        self.end(MAC_C, IP_C, -2)
        baseline = self.ping(0, [(None, IP_C)])
        self.ping(5, [])
        result = self.report(2, 7)
        self.assertEqual(result["changes"], [])
        scope = result["coverage"][0]
        self.assertEqual((scope["comparison"], scope["baseline"]["selected_run"]["batch_id"],
                          scope["not_observed_without_baseline_sighting"]), ("comparable", baseline, 1))

    def test_reply_attribution_uses_the_assignment_open_when_it_was_observed(self):
        self.raw["networks"]["lab"]["cidr"] = "192.0.2.0/25"
        other_scope = config.validate_policy(self.raw, self.home)
        moment = 0.001
        # name: (identified at the reply address, assignment ended, sighted by the day 0 reply)
        cases = {"open": (-4, None, True), "identified at the reply": (0, None, True),
                 "identified just after": (moment, None, False), "identified later": (1, None, False),
                 "ended before": (-4, -2, False), "ended at the reply": (-4, 0, False),
                 "ended just after": (-4, moment, True), "ended by since": (-4, 2, True),
                 "ended in window": (-4, 3, True)}
        devices = {name: (f"00:11:22:33:55:{index:02x}", f"192.0.2.{40 + index}")
                   for index, name in enumerate(cases)}
        # A second open address keeps every device eligible for the day 5 absence decision.
        self.ping(-5, [(mac, f"192.0.2.{80 + index}") for index, (mac, _) in enumerate(devices.values())],
                  policy=other_scope)
        self.ping(0, [(None, address) for _, address in devices.values()])
        for at in sorted({evidence for evidence, _, _ in cases.values()}):
            self.ping(at, [devices[name] for name, case in cases.items() if case[0] == at], policy=other_scope)
        for name, (_, ended, _) in cases.items():
            if ended is not None:
                self.end(*devices[name], ended)
        self.ping(5, [])
        result = self.report(2, 7)
        listed = {item["device_id"]: item["baseline_basis"] for item in result["changes"]
                  if item["category"] == "not_observed"}
        for name, (_, _, sighted) in cases.items():
            with self.subTest(name=name):
                self.assertEqual(listed.get(self.owner(devices[name][0])), "address_reply_only" if sighted else None)
        self.assertEqual({scope["scope_value"]: scope["not_observed_without_baseline_sighting"]
                          for scope in result["coverage"]}, {"192.0.2.0/24": 4, "192.0.2.0/25": 0})

    def test_each_source_first_record_is_reported_when_another_source_holds_the_value(self):
        self.ping(0, [(MAC_A, IP_A)])
        device = self.owner(MAC_A)
        old = self.hostname(device, "steady", 0)
        interface = self.store.connection.execute(
            "SELECT id FROM interfaces WHERE device_id=?", (device,)).fetchone()[0]
        with self.store.transaction():
            # The same source repeating its value in another evidence class is not a new source.
            core.append_fact(self.store, "device", device, "hostname", "steady", "ssh:lab-router", "observed",
                             storage.timestamp(day(4)))
        new = core.record_direct_fact(self.store, "device", device, "hostname", "steady", "ssh:second",
                                      "ssh_response", now=day(5))
        asserted = core.add_address(self.store, interface, IP_A, 32, now=day(5))
        self.assertEqual(self.report(2, 4.5)["changes"], [])
        result = self.report(2, 7, limit=1)
        name = self.entry(result, "device_fact", device, "hostname")
        self.assertEqual((name["change"], name["before"][0]["id"], name["conflicting_values"]),
                         ("first_recorded_by_source", old, False))
        # The new source's evidence is shown first, even when the page is too small for every source.
        self.assertEqual((name["after"][0]["id"], name["after"][0]["source"], name["after_omitted_count"]),
                         (new, "ssh:second", 2))
        address = self.entry(self.report(2, 7), "address", device)
        self.assertEqual((address["change"], address["after"][0]["assignment_id"], address["after"][0]["confidence"]),
                         ("first_recorded_by_source", asserted, "user_supplied"))

        # Repeats stay quiet. Ending one source's assignment is a change while the other still holds it.
        core.record_direct_fact(self.store, "device", device, "hostname", "steady", "ssh:second", "ssh_response",
                                now=day(8))
        self.assertEqual(self.report(7, 9)["changes"], [])
        core.end_address(self.store, asserted, now=day(10))
        ended = self.entry(self.report(9, 11), "address", device)
        self.assertEqual((ended["change"], ended["before"][0]["assignment_id"], ended["before"][0]["ended_at"]),
                         ("changed", asserted, storage.timestamp(day(10))))
        self.assertEqual([item["source"] for item in ended["after"]], ["ping"])

    def test_change_bound_covers_ordinary_changes_and_absences_together(self):
        self.week()
        self.assertEqual(self.report(2, 7)["change_counts"]["not_observed"], 1)
        params = {"view": "changes", "since": storage.timestamp(day(2)), "until": storage.timestamp(day(7))}
        for bound, refused in ((6, False), (5, True)):
            with self.subTest(bound=bound):
                small = replace(self.policy, limits=replace(self.policy.limits, observations=bound))
                result = json.loads(tools.Handlers(lambda small=small: small).query(params))
                if refused:
                    self.assertIn("exceeds limits.observations", result["error"])
                else:
                    self.assertEqual(result["total_count"], 6)

    def test_late_commit_for_the_window_makes_a_continuation_stale(self):
        ids = self.week()
        query = tools.Handlers(lambda: self.policy).query
        assignment = self.entry(self.report(2, 7), "address", ids["b"])["after"][0]["assignment_id"]
        pending = []
        commits = {
            "operator or direct fact": lambda: self.hostname(ids["b"], "renamed", 6),
            "stored run": lambda: pending.append(self.ping(6, [(MAC_A, IP_A)], apply=False)),
            "applied run": lambda: self.apply(pending[0], 6),
            "ended assignment": lambda: core.end_address(self.store, assignment, now=day(6))}
        for name, commit in commits.items():
            with self.subTest(commit=name):
                following = self.report(2, 7, limit=1)["next_query"]
                commit()
                refused = json.loads(query(following))
                self.assertTrue(refused.get("error", "").startswith("evidence_version: "), refused)
                self.assertEqual(self.cli(["query", "--query-json", json.dumps(following)])[0], 2)

        # Later evidence is outside the window, so the same continuation stays valid.
        full, page = self.report(2, 7), self.report(2, 7, limit=1)
        self.ping(8, [(MAC_A, IP_A), (MAC_C, IP_C)])
        self.hostname(ids["a"], "after the window", 8)
        seen = self.keys(page)
        while page["next_query"]:
            page = json.loads(query(page["next_query"]))
            seen += self.keys(page)
        self.assertEqual(seen, self.keys(full))

    def test_continuation_never_exceeds_the_local_page_offset(self):
        self.week()
        small = replace(self.policy, limits=replace(self.policy.limits, page_offset=1))
        query = tools.Handlers(lambda: small).query
        first = self.report(2, 7, policy=small, limit=1)
        self.assertIsNone(first["next_query_unavailable"])
        last = json.loads(query(first["next_query"]))
        self.assertEqual((last["offset"], last["has_more"], last["next_query"]), (1, True, None))
        self.assertIn("limits.page_offset", last["next_query_unavailable"])
        refused = json.loads(query({**first["next_query"], "offset": 2}))
        self.assertTrue(refused["error"].startswith("offset: "), refused)
        self.assertIsNone(self.report(2, 7)["next_query_unavailable"])

    def limited(self, input_chars):
        """Apply one lowered text limit to both the tool policy and the CLI's own configuration."""
        self.raw["limits"]["input_chars"] = input_chars
        (self.home / "network-atlas" / "config.yaml").write_text(json.dumps(self.raw))
        return config.validate_policy(self.raw, self.home)

    def pages(self, params, policy, *, clock=None):
        """Follow next_query unchanged, one second later per page, requiring the CLI to agree with the tool."""
        pages, clock = [], clock or day(20)
        while params:
            with patch.object(query, "utc_now", return_value=clock + timedelta(seconds=len(pages))):
                page = json.loads(tools.Handlers(lambda: policy).query(params))
                self.assertNotIn("error", page)
                self.assertEqual(self.cli(["query", "--query-json", json.dumps(params)]), (0, page))
            pages.append(page)
            params = page["next_query"]
        return pages

    def content(self, pages):
        return [{key: value for key, value in page.items() if not key.startswith("next_query")} for page in pages]

    def test_continuation_fits_a_short_text_limit_with_exact_window_and_content(self):
        ids = self.week()
        # Both ends are 25 characters; the stored form of the same instants is 27.
        explicit = {"view": "changes", "since": "2026-10-02T12:00:00+00:00", "until": "2026-10-07T07:00:00-05:00",
                    "limit": 1}
        defaulted = {key: value for key, value in explicit.items() if key != "until"}
        window = {"since": storage.timestamp(day(2)), "until": storage.timestamp(day(7))}
        cases = {"explicit end": (explicit, None), "default end": (defaulted, day(7)),
                 "default end with a short fraction": (defaulted, day(7) + timedelta(milliseconds=500))}
        expected = {name: self.pages(params, self.limited(4096), clock=clock)
                    for name, (params, clock) in cases.items()}
        small = self.limited(25)
        for name, (params, clock) in cases.items():
            with self.subTest(name=name):
                pages = self.pages(params, small, clock=clock)
                self.assertEqual(len(pages), 6)
                self.assertFalse(pages[-1]["has_more"])
                self.assertEqual(self.content(pages), self.content(expected[name]))
                self.assertEqual([page["next_query"]["evidence_version"] for page in pages[:-1]],
                                 [page["next_query"]["evidence_version"] for page in expected[name][:-1]])
                # A roomy policy keeps repeating the stored form.
                following = expected[name][0]["next_query"]
                self.assertEqual({key: following[key] for key in window}, expected[name][0]["window"])
        self.assertEqual(expected["explicit end"][0]["window"], window)
        self.assertEqual(expected["default end with a short fraction"][0]["window"]["until"],
                         "2026-10-07T12:00:00.500000Z")

        following = self.pages(explicit, small)[0]["next_query"]
        self.hostname(ids["b"], "renamed", 6)
        refused = json.loads(tools.Handlers(lambda: small).query(following))
        self.assertTrue(refused["error"].startswith("evidence_version: "), refused)
        self.assertEqual(self.cli(["query", "--query-json", json.dumps(following)])[0], 2)

    def test_continuation_that_cannot_fit_the_text_limit_is_explained(self):
        self.week()
        small = self.limited(25)
        params = {"view": "changes", "since": "2026-10-02T12:00:00Z", "limit": 1}
        fraction = day(7) + timedelta(microseconds=123456)
        token = "123456789-12345-12345-1234"
        for name, clock, version, unfit in (
                ("fractional end", fraction, None, "until"), ("evidence token", day(7), token, "evidence_version"),
                ("both", fraction, token, "until and evidence_version")):
            with self.subTest(name=name):
                # Millions of rows would be needed to store a token this long.
                stored = patch.object(changes, "_evidence_version", return_value=version) if version else nullcontext()
                with stored:
                    pages = self.pages(params, small, clock=clock)
                self.assertEqual(len(pages), 1)
                self.assertEqual((pages[0]["has_more"], pages[0]["total_count"], len(pages[0]["changes"])),
                                 (True, 6, 1))
                self.assertEqual(pages[0]["window"]["until"], storage.timestamp(clock))
                reason = pages[0]["next_query_unavailable"]
                self.assertTrue(reason.startswith(f"limits.input_chars: more entries exist, but the exact {unfit} "),
                                reason)
                # A shorter end is suggested only where it would be enough.
                self.assertEqual("whole-second until" in reason, unfit == "until")
        # At exactly the stored width the same fractional end continues.
        self.assertEqual(len(self.pages(params, self.limited(27), clock=fraction)), 6)

    def test_text_limit_advice_separates_a_larger_page_from_a_raised_limit(self):
        self.week()
        full = self.keys(self.report(2, 7))
        params = {"view": "changes", "since": "2026-10-02T12:00:00Z"}
        fraction, token = day(7) + timedelta(microseconds=123456), "123456789-12345-12345-1234"
        for name, clock, version in (("until", fraction, None), ("evidence_version", day(7), token),
                                     ("both", fraction, token)):
            stored = patch.object(changes, "_evidence_version", return_value=version) if version else nullcontext()
            with self.subTest(unfit=name), stored:
                self.raw["limits"]["result_count"] = 5
                small = self.limited(25)
                first, = self.pages({**params, "limit": 1}, small, clock=clock)
                # The largest page this policy accepts still leaves one of six changes out.
                larger, = self.pages({**params, "limit": 5}, small, clock=clock)
                self.assertEqual((larger["has_more"], larger["total_count"], len(larger["changes"]),
                                  larger["next_query"]), (True, 6, 5, None))
                refused = json.loads(tools.Handlers(lambda small=small: small).query({**params, "limit": 6}))
                self.assertTrue(refused["error"].startswith("limit: "), refused)
                advice = larger["next_query_unavailable"]
                self.assertEqual(advice, first["next_query_unavailable"])
                self.assertIn("repeat from offset 0", advice)
                self.assertIn("raise limits.input_chars to fit the exact until and evidence_version", advice)
                self.assertIn("A larger limit helps only if all changes and coverage fit one page "
                              "within limits.result_count", advice)
                self.assertEqual("whole-second until" in advice, name == "until")
                self.assertEqual("changes the window" in advice, name == "until")

                # A shorter end is enough for until alone, and it is a different window.
                whole = self.pages({**params, "until": "2026-10-07T12:00:00Z", "limit": 5}, small, clock=clock)
                self.assertEqual(whole[-1]["has_more"], name != "until")
                self.assertEqual(whole[0]["window"] == larger["window"], clock == day(7))

                # Raising the text limit completes the same window with the same page size.
                pages = self.pages({**params, **larger["window"], "limit": 5}, self.limited(27), clock=clock)
                self.assertEqual([page["has_more"] for page in pages], [True, False])
                self.assertEqual([page["window"] for page in pages], [larger["window"]] * 2)
                self.assertEqual([key for page in pages for key in self.keys(page)], full)

                # A larger page is enough once the policy admits one that holds everything.
                self.raw["limits"]["result_count"] = 6
                only, = self.pages({**params, "limit": 6}, self.limited(25), clock=clock)
                self.assertEqual((only["has_more"], only["next_query_unavailable"], self.keys(only)),
                                 (False, None, full))

    def test_text_limit_also_stops_a_page_that_leaves_out_only_coverage(self):
        self.ping(0, [(MAC_A, IP_A)])
        self.raw["networks"]["lab"]["cidr"] = "192.0.2.0/25"
        self.ping(5, [(MAC_A, IP_A)], policy=config.validate_policy(self.raw, self.home))
        small, clock = self.limited(25), day(7) + timedelta(microseconds=123456)
        params = {"view": "changes", "since": "2026-10-02T12:00:00Z"}
        part, = self.pages({**params, "limit": 1}, small, clock=clock)
        self.assertEqual((part["total_count"], part["coverage_total_count"], len(part["coverage"]), part["has_more"]),
                         (0, 2, 1, True))
        self.assertIn("all changes and coverage", part["next_query_unavailable"])
        whole, = self.pages({**params, "limit": 2}, small, clock=clock)
        self.assertEqual((len(whole["coverage"]), whole["has_more"], whole["next_query_unavailable"]),
                         (2, False, None))

    def test_inspection_repeats_ended_address_and_new_device_relationship(self):
        interface = core.add_interface(self.store, self.device, "eth0", now=day(0))
        assignment = core.add_address(self.store, interface, IP_A, 24, now=day(0))
        device = self.ssh(5, "inspected")["new"][0]
        self.update("relationship", {"target_device": self.device, "relationship_type": "hosted_on"},
                    device=device, now=day(5))
        core.end_address(self.store, assignment, now=day(5))
        result = self.report(2, 7)
        # Unresolved originals never become a device without an ID.
        self.assertEqual(self.keys(result), [("device_presence", device, "newly_observed"),
                                             ("address", self.device, "assignment")])
        self.assertEqual(result["changes"][0]["relationships"][0]["value"]["target_device"], self.device)
        ended = result["changes"][1]
        self.assertEqual((ended["before"][0]["ended_at"], ended["after"]), (storage.timestamp(day(5)), []))
        self.assertIsNotNone(ended["before"][0]["ended_event_id"])
        self.ssh(8, "inspected")
        self.assertEqual(self.report(7, 9)["changes"], [])

    def test_no_baseline_missing_store_and_shared_profile(self):
        self.ping(5, [(MAC_A, IP_A)])
        result = self.report(-2, 7)
        self.assertEqual((result["baseline"]["status"], result["change_counts"]["not_observed"]), ("none", 0))
        self.assertIn("not proof that the network changed", result["baseline"]["meaning"])
        self.assertEqual({item["change"] for item in result["changes"]}, {"newly_recorded", "newly_observed"})

        shared = config.validate_policy(
            {"store": {"shared_sqlite_path": str(self.policy.database)}}, self.home / "second")
        foreign = self.report(-2, 7, policy=shared)
        self.assertEqual(foreign["changes"], result["changes"])
        self.assertEqual([scope["local_policy_context"] for scope in result["coverage"] + foreign["coverage"]],
                         [True, False])

        empty = config.validate_policy({}, self.home / "empty")
        result = self.report(2, 7, policy=empty)
        self.assertEqual((result["changes"], result["coverage"], result["baseline"]["status"]), ([], [], "none"))
        stale = json.loads(tools.Handlers(lambda: empty).query(
            {"view": "changes", **result["window"], "offset": 1, "evidence_version": "1-1-1-0"}))
        self.assertTrue(stale["error"].startswith("evidence_version: "), stale)
        self.assertFalse(empty.database.exists())

    def test_repeated_history_beyond_the_change_bound_stays_within_a_short_deadline(self):
        devices = [storage.identifier() for _ in range(5000)]
        with self.store.transaction():
            for number in (0, 5):
                for device in devices:
                    if not number:
                        self.store.connection.execute("INSERT INTO devices(id,created_at) VALUES (?,?)",
                                                      (device, storage.timestamp(day(0))))
                    core.append_fact(self.store, "device", device, "hostname", device, "ssh:lab-router", "observed",
                                     storage.timestamp(day(number)), qualified=True, evidence_kind="ssh_response")
        self.hostname(devices[0], "renamed", 6)
        short = replace(self.policy, limits=replace(self.policy.limits, operation_timeout_seconds=5))
        self.assertGreater(len(devices), short.limits.observations)
        self.assertEqual(self.keys(self.report(2, 7, policy=short)), [("device_fact", devices[0], "hostname")])

    def test_invalid_windows_and_exceeded_limits_are_refused(self):
        self.week()
        since, until = (storage.timestamp(day(number)) for number in (2, 7))
        query = tools.Handlers(lambda: self.policy).query
        for params, field in (({}, "since"), ({"since": "last week"}, "since"), ({"since": "2026-10-01"}, "since"),
                              ({"since": until, "until": since}, "since"),
                              ({"since": since, "until": "2999-01-01T00:00:00Z"}, "until"),
                              ({"since": since, "device_id": self.device}, "view")):
            with self.subTest(params=params):
                self.assertTrue(json.loads(query({"view": "changes", **params}))["error"].startswith(field + ": "))
        self.assertIn("error", json.loads(query({"since": since})))
        window = {"view": "changes", "since": since, "until": until}
        for limits, text in (({"observations": 2}, "narrower window"), ({"output_bytes": 512}, "bounds")):
            small = replace(self.policy, limits=replace(self.policy.limits, **limits))
            self.assertIn(text, json.loads(tools.Handlers(lambda small=small: small).query(window))["error"])
