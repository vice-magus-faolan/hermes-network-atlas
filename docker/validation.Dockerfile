# SPDX-License-Identifier: GPL-3.0-or-later
# Dependencies and native installer checks run online; Atlas checks run offline.
FROM python:3.14.7-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates git build-essential libffi-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
# Select a release by tag and its full source commit together. A tag that does
# not resolve to the expected commit fails here; the compatibility tests then
# verify that the CLI actually selected at runtime is this unmodified tree.
ARG HERMES_REF=v1.0.7
ARG HERMES_COMMIT=364f6582025d4c9c85690e1030924699f175b02d
RUN git clone --depth 1 --branch "$HERMES_REF" https://github.com/NousResearch/hermes-agent.git /opt/hermes \
    && actual=$(git -C /opt/hermes rev-parse HEAD) \
    && if [ "$actual" != "$HERMES_COMMIT" ]; then \
         echo "Hermes $HERMES_REF: expected commit $HERMES_COMMIT, cloned $actual" >&2; exit 1; \
       fi
COPY requirements-test.txt /opt/requirements-test.txt
# PM's frozen build uses the release's uv.lock and supported editable install.
# Native installer checks use these image-owned PM tools and cache inputs.
ENV HERMES_HOME=/opt/build-home HERMES_RUNTIME_DIR=/opt/atlas-runtime/tools
RUN cd /opt/hermes \
    && python3 -m pm.build_env --source /opt/hermes --out /opt/atlas-venv \
       --cache /opt/atlas-runtime/uv-cache \
    && python3 -m pip --python /opt/atlas-venv install --disable-pip-version-check --no-cache-dir \
       -r /opt/requirements-test.txt \
    && useradd --create-home atlas \
    && mkdir /workspace && chown atlas:atlas /workspace \
    && chown -R atlas:atlas /opt/hermes /opt/atlas-runtime
# Only public source enters the image; no host homes, receipts or Docker socket.
COPY --chown=atlas:atlas . /workspace/network-atlas
USER atlas
WORKDIR /workspace/network-atlas
ENV HOME=/home/atlas HERMES_HOME=/home/atlas/hermes-test PYTHONDONTWRITEBYTECODE=1 \
    NETWORK_ATLAS_HERMES_ROOT=/opt/hermes PATH=/opt/atlas-venv/bin:$PATH \
    NETWORK_ATLAS_EXPECTED_HERMES_REF=$HERMES_REF NETWORK_ATLAS_EXPECTED_HERMES_COMMIT=$HERMES_COMMIT
# Real fresh-home enablement resolves dependencies and therefore needs network.
# A failing installer assertion fails the ordinary image build, including CI.
RUN python3 -m pytest -q -rP tests/test_compatibility.py
CMD ["sh", "-ec", "ruff check . && ruff check --select C901 --config 'lint.mccabe.max-complexity = 15' __init__.py config.py commands.py tools.py conversion.py endpoints.py endpoint_continuation.py endpoint_selection.py host_schedule.py batches.py storage.py topology.py query.py reconcile.py identification.py connections.py health.py && hermes --version && hermes plugins validate . && hermes plugins doctor . --ci && python3 -m pytest -q -rP --ignore=tests/test_compatibility.py"]
