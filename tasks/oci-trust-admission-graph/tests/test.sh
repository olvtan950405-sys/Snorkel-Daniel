#!/usr/bin/env bash
set -uo pipefail

if [ "$PWD" = "/" ]; then
    echo "Error: No working directory set." >&2
    mkdir -p /logs/verifier
    echo 0 > /logs/verifier/reward.txt
    exit 0
fi

mkdir -p /logs/verifier
echo 0 > /logs/verifier/reward.txt

# oci-trust is interpreted JavaScript: `make` checks every source with `node --check`. If
# the agent left a source that would fail at parse time, refuse to grade — mirroring a
# compiled task that refuses a broken build. Nothing is fetched from the network here.
if ! make -C /app >/dev/null 2>&1; then
    echo "node --check failed; refusing to test a tree that will not parse" >&2
    echo 0 > /logs/verifier/reward.txt
    exit 0
fi

# pytest and pytest-json-ctrf are pre-installed in the image via the Dockerfile.
python3 -m pytest -o cache_dir=/tmp/pytest_cache --ctrf /logs/verifier/ctrf.json /tests/test_outputs.py -rA
rc=$?

if [ "$rc" -eq 0 ]; then
    echo 1 > /logs/verifier/reward.txt
else
    echo 0 > /logs/verifier/reward.txt
fi
