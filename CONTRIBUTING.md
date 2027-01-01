# Contributing

This project is licensed GPL-3.0-or-later. Read [README.md](README.md),
[SECURITY.md](SECURITY.md), and the relevant feature guide before changing behavior.

Run `python3 -m pytest -q` as a non-root user with an official tested Hermes release
(v0.21.7, v0.22.5, v0.23.6 or v1.0.7), its installed `hermes` CLI on PATH, and
requirements-test.txt. Set `NETWORK_ATLAS_EXPECTED_HERMES_REF` to the release tag
and `NETWORK_ATLAS_EXPECTED_HERMES_COMMIT` to its full upstream commit: the
compatibility tests fail unless the CLI actually selected reports that release
from an unmodified checkout at that commit. The native installer
tests need network for dependency resolution; Atlas application fixtures refuse
Python network connections. Docker adds network isolation for application-test
children. Add behavioral tests for changed behavior; regression tests should prove
the prior failure where practical. Tests never use live network/device/config/
credential data. If Hermes is not importable, `NETWORK_ATLAS_HERMES_ROOT` can point
to its stock checkout. Never modify a production Hermes environment for tests.

## Reproduce verification with Docker

From the repository root, with Docker available:

```sh
docker build --file docker/validation.Dockerfile --tag hermes-network-atlas-tests:local .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges hermes-network-atlas-tests:local
```

The build runs tests/test_compatibility.py online: selected-runtime identity, a
pinned local-Git `plugins install --ref ... --yes-deps --enable`, and directory
enablement in fresh non-root homes. The container runs everything else without
network. The default is Hermes v1.0.7. CI runs each pin below as its own Linux
x86_64 job; the required `test (ubuntu-24.04)` check passes only when every pin
passes. Select another CI pin with both build arguments; a tag and commit that
do not match fail the build:

| Release | `HERMES_COMMIT` |
| --- | --- |
| v0.21.7 (manifest minimum) | 71d34bad1045610252eda02ee79549436896e784 |
| v0.22.5 | bf0203a794a07aac3ff764972ab9087baa4e4f4e |
| v0.23.6 | a6d60eda2aa6d0bf59189a79647ca8e35600a141 |
| v1.0.7 (latest stable, 2026-12-19) | 364f6582025d4c9c85690e1030924699f175b02d |

```sh
docker build --build-arg HERMES_REF=v0.21.7 \
  --build-arg HERMES_COMMIT=71d34bad1045610252eda02ee79549436896e784 \
  --file docker/validation.Dockerfile --tag hermes-network-atlas-tests:v0.21.7 .
```

Each pin builds a multi-gigabyte image; check free Docker space first and remove your own test
tags afterwards. The supported range is stated once, in the
[README](README.md#requirements-and-installation). Package metadata can lag the tag
(v1.0.7's `pyproject.toml` says 1.0.6), so identity is checked from the selected
CLI's own report and its source commit, not from package metadata.

## Style and changes

Install the pinned tools with `python3 -m pip install -r requirements-test.txt`,
then run `ruff check .` from the repository root. The same check runs in the
ordinary Docker/CI verification path. Ruff checks E/F errors, Bugbear warnings
and production assertions, with a 120-column line limit to accommodate SQL and
structured fixtures. Intentional assertions are allowed only under `tests/`.
Settings live in `ruff.toml`, separate from Python packaging metadata so the
lint configuration does not affect Hermes plugin dependency resolution.
This is a lint check, not a required formatter pass.

The Docker entrypoint (`CMD` in `docker/validation.Dockerfile`) also enforces
C901 at 15 for these files: `__init__.py`, `config.py`, `commands.py`,
`tools.py`, `conversion.py`, `endpoints.py`, `endpoint_continuation.py`,
`endpoint_selection.py`, `host_schedule.py`, `batches.py`, `storage.py`,
`topology.py`, `query.py`, `reconcile.py`, `identification.py`, `connections.py`
and `health.py`. CI also reports
findings above 10 for the same files without failing; the diagnostics are not exact scores.

Prefer simple standard-library Python, small typed boundaries, and focused
Conventional Commits. Explain non-obvious intent and failure behavior. Avoid
abstractions for hypothetical integrations. Soft-warn on cyclomatic complexity
near 10; justify or refactor above 15. Keep documentation aligned with behavior.

Do not publish live atlas/config/exports, credentials, host-specific policy,
logs, or scratch state. Keep ignores surgical; future docs, fixtures, and
schemas must stay visible. Fixtures and example files are explicitly synthetic.
Do not add persistent services, arbitrary command/range interfaces, privilege
escalation, unnecessary dependencies, or fabricated topology.
