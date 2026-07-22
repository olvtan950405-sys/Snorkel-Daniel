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

# Remove any stale binary, then build whatever Go sources the agent left behind.
# The Go toolchain, make, openssl, and sha256sum are baked into the image; nothing
# is fetched from the network here (GOPROXY=off, no external modules).
rm -f /app/bin/provgate
if ! make -C /app >/dev/null 2>&1; then
    echo "build failed; refusing to test a missing binary" >&2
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
