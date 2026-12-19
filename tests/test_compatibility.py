# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual CLI identity, pinned Git installation and directory enablement.

These run in the online build phase: the installer resolves dependencies. They
use only synthetic disposable homes and a local Git fixture of this checkout.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest

from ruamel.yaml import YAML

from helpers import copy_plugin, scratch_home
from test_runtime import runtime_root

EXPECTED_REF = "NETWORK_ATLAS_EXPECTED_HERMES_REF"
EXPECTED_COMMIT = "NETWORK_ATLAS_EXPECTED_HERMES_COMMIT"
BANNER = re.compile(r"\AHermes Agent v(?P<version>[0-9]+\.[0-9]+\.[0-9]+)(?=[ (\r\n]|\Z)")
INSTALL_DIRECTORY = re.compile(r"(?m)^Install directory: (?P<path>.+)$")


def runtime_identity_errors(banner: str, commit: str, tracked_changes: str, *, expected_ref: str,
                            expected_commit: str, install_directory: Path, native_root: Path) -> list[str]:
    """Compare the selected CLI's own report and its source tree with the requested release.

    A version-looking banner alone is not identity: package metadata can lag
    tags and any checkout can print a plausible version. The full commit binds
    the banner to the release, clean tracked files exclude a patched tree, and
    the native-root match keeps in-process smoke tests on the same runtime.
    """
    errors = []
    reported = BANNER.match(banner)
    if reported is None:
        errors.append(f"unrecognized version banner {banner.splitlines()[0] if banner else ''!r}")
    elif "v" + reported["version"] != expected_ref:
        errors.append(f"expected Hermes {expected_ref}, selected CLI reports v{reported['version']}")
    if commit != expected_commit:
        errors.append(f"expected commit {expected_commit}, selected install {install_directory} is at {commit}")
    if tracked_changes:
        errors.append(f"selected install {install_directory} has modified tracked files")
    if install_directory != native_root:
        errors.append(f"selected CLI install {install_directory} differs from native test root {native_root}")
    return errors


class NativeCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = scratch_home()
        self.addCleanup(self.temp.cleanup)
        self.scratch = Path(self.temp.name)
        self.home = self.scratch / "hermes"
        (self.home / "plugins").mkdir(parents=True)
        # Explicitly empty opt-in avoids legacy migration grandfathering a
        # manually placed plugin. Only the real enable command may select it.
        (self.home / "config.yaml").write_text(json.dumps({"plugins": {"enabled": [], "disabled": []}}))
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.scratch / "user"), "HERMES_HOME": str(self.home),
            "TMPDIR": str(self.scratch), "PYTHONDONTWRITEBYTECODE": "1",
            "HERMES_BUNDLED_PLUGINS": str(self.scratch / "empty-bundled"),
            "HERMES_ENABLE_PROJECT_PLUGINS": "0", "HERMES_DISABLE_LAZY_INSTALLS": "1",
            "HERMES_MANAGED": "false", "NO_COLOR": "1", "COLUMNS": "200",
            "XDG_CONFIG_HOME": str(self.scratch / "xdg-config"),
            "XDG_CACHE_HOME": str(self.scratch / "xdg-cache"),
            "XDG_DATA_HOME": str(self.scratch / "xdg-data"),
        }
        # The image owns these pre-acquired PM tools/cache; never borrow a host
        # account or profile. A normal installed runtime can use its own defaults.
        if "HERMES_RUNTIME_DIR" in os.environ:
            self.env["HERMES_RUNTIME_DIR"] = os.environ["HERMES_RUNTIME_DIR"]
        self.hermes = shutil.which("hermes")
        self.assertIsNotNone(self.hermes, "Installed stock Hermes CLI is required")
        self.assertNotEqual(os.geteuid(), 0, "Compatibility must run as the non-root test user")

    def cli(self, *args):
        assert self.hermes is not None
        return subprocess.run([self.hermes, *args], env=self.env, cwd=self.scratch,
                              input="", capture_output=True, text=True, timeout=180)

    def git(self, directory: Path, *args):
        result = subprocess.run(["git", "-C", str(directory), *args], env=self.env, capture_output=True,
                                text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout.strip()

    def selection_status(self):
        result = self.cli("plugins", "list", "--user", "--json")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        rows = json.loads(result.stdout)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "network-atlas")
        return rows[0]["status"]

    def assert_empty_status(self):
        status = self.cli("network-atlas", "status")
        self.assertEqual(status.returncode, 0, status.stdout + status.stderr)
        data = json.loads(status.stdout)
        self.assertEqual(data["known_devices"], 0)
        self.assertEqual(data["observed_devices"], 0)
        self.assertEqual(data["configured_scopes"], [])
        self.assertIsNone(data["last_discovery"])
        self.assertIsNone(data["last_inspection"])
        self.assertFalse((self.home / "plugin-data" / "network-atlas" / "atlas.sqlite3").exists())
        return status

    def test_selected_runtime_is_requested_stock_release(self):
        expected_ref = os.environ.get(EXPECTED_REF, "")
        expected_commit = os.environ.get(EXPECTED_COMMIT, "")
        self.assertRegex(expected_ref, r"\Av[0-9]+\.[0-9]+\.[0-9]+\Z", f"{EXPECTED_REF} must name the release tag")
        self.assertRegex(expected_commit, r"\A[0-9a-f]{40}\Z", f"{EXPECTED_COMMIT} must be the full commit")
        version = self.cli("--version")
        self.assertEqual(version.returncode, 0, version.stdout + version.stderr)
        location = INSTALL_DIRECTORY.search(version.stdout)
        self.assertIsNotNone(location, version.stdout)
        assert location is not None
        installed = Path(location["path"].strip()).resolve()
        errors = runtime_identity_errors(
            version.stdout, self.git(installed, "rev-parse", "HEAD"),
            self.git(installed, "status", "--porcelain", "--untracked-files=no"),
            expected_ref=expected_ref, expected_commit=expected_commit,
            install_directory=installed, native_root=runtime_root())
        self.assertEqual(errors, [], "runtime identity mismatch: " + "; ".join(errors))
        print(f"Selected stock runtime: {expected_ref} {expected_commit} at {installed}", flush=True)

    def test_pinned_local_git_install_enables_exact_revision(self):
        # A local Git copy of the shipped files is the acquisition path the
        # public HTTPS command uses, without network access to this repository.
        source = self.scratch / "atlas-source"
        copy_plugin(source)
        self.git(source, "init", "--quiet")
        self.git(source, "add", "--all")
        self.git(source, "-c", "user.name=Atlas Test", "-c", "user.email=atlas@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "synthetic fixture")
        revision = self.git(source, "rev-parse", "HEAD")
        result = self.cli("plugins", "install", source.as_uri(), "--ref", revision, "--yes-deps", "--enable")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.selection_status(), "enabled")
        installed = self.home / "plugins" / "network-atlas"
        for shipped in ("plugin.yaml", "__init__.py", "storage_schema.sql"):
            self.assertEqual((installed / shipped).read_bytes(), (source / shipped).read_bytes())
        record = json.loads((self.home / "plugins" / ".install-metadata.json").read_text())["network-atlas"]
        self.assertEqual(record["revision"], revision)
        self.assertIs(record["pinned"], True)
        selected = YAML(typ="safe").load((self.home / "config.yaml").read_text())
        self.assertIn("network-atlas", selected["plugins"]["enabled"])
        status = self.assert_empty_status()
        print(f"Native pinned install at {revision}: " + status.stdout.strip(), flush=True)

    def test_supported_runtime_native_enable_and_empty_status(self):
        copy_plugin(self.home / "plugins" / "network-atlas")
        self.assertEqual(self.selection_status(), "not enabled")
        result = self.cli("plugins", "enable", "network-atlas")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.selection_status(), "enabled")
        selected = YAML(typ="safe").load((self.home / "config.yaml").read_text())
        self.assertIn("network-atlas", selected["plugins"]["enabled"])
        status = self.assert_empty_status()
        raw = {"networks": {"lab": {"cidr": "192.0.2.0/29"}}}
        configured = self.cli("config", "set", "plugins.entries.network-atlas.settings.policy", json.dumps(raw))
        self.assertEqual(configured.returncode, 0, configured.stdout + configured.stderr)
        selected = YAML(typ="safe").load((self.home / "config.yaml").read_text())
        self.assertEqual(selected["plugins"]["entries"]["network-atlas"]["settings"]["policy"], raw)
        refreshed = self.cli("network-atlas", "status")
        self.assertEqual(refreshed.returncode, 0, refreshed.stdout + refreshed.stderr)
        self.assertEqual(json.loads(refreshed.stdout)["configured_networks"], ["lab"])
        self.assertFalse((self.home / "plugin-data" / "network-atlas" / "atlas.sqlite3").exists())
        print("Native supported enable: " + result.stdout.strip(), flush=True)
        print("Native fresh-home status: " + status.stdout.strip(), flush=True)


class RuntimeIdentityContractTests(unittest.TestCase):
    """Offline checks that a valid but different stock release is rejected."""

    root = Path("/opt/hermes")
    v107 = "364f6582025d4c9c85690e1030924699f175b02d"
    v0236 = "a6d60eda2aa6d0bf59189a79647ca8e35600a141"

    def errors(self, banner, commit, *, ref="v1.0.7", expected=v107, changes="", native=None):
        return runtime_identity_errors(banner, commit, changes, expected_ref=ref, expected_commit=expected,
                                       install_directory=self.root, native_root=native or self.root)

    def test_matching_release_commit_and_root_is_accepted(self):
        self.assertEqual(self.errors("Hermes Agent v1.0.7 (2026.9.24) · stable\n", self.v107), [])

    def test_other_valid_release_is_rejected_in_both_directions(self):
        older = self.errors("Hermes Agent v0.23.6 (2026.9.24)\n", self.v0236)
        self.assertEqual(older, ["expected Hermes v1.0.7, selected CLI reports v0.23.6",
                                 f"expected commit {self.v107}, selected install /opt/hermes is at {self.v0236}"])
        newer = self.errors("Hermes Agent v1.0.7 (2026.9.24)\n", self.v107, ref="v0.23.6", expected=self.v0236)
        self.assertEqual(len(newer), 2)
        self.assertIn(f"expected commit {self.v0236}, selected install /opt/hermes is at {self.v107}", newer)

    def test_matching_banner_does_not_hide_wrong_commit_patch_or_root(self):
        banner = "Hermes Agent v1.0.7 (2026.9.24)\n"
        self.assertEqual(len(self.errors(banner, self.v0236)), 1)
        self.assertEqual(self.errors(banner, self.v107, changes=" M hermes_cli/plugins.py"),
                         ["selected install /opt/hermes has modified tracked files"])
        self.assertEqual(len(self.errors(banner, self.v107, native=Path("/elsewhere"))), 1)
        self.assertEqual(len(self.errors("Hermes Agent v1.0.70\n", self.v107)), 1)
        self.assertEqual(self.errors("hermes unknown\n", self.v107), ["unrecognized version banner 'hermes unknown'"])
