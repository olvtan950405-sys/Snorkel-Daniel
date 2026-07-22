#!/usr/bin/env bash
# Build the shipped default fixture under /app/data (topology, probes, key ring, and
# per-edge signatures). The heavy lifting is in make-fixture.py; Ed25519 key generation
# and signing use openssl. Nothing is fetched from the network and no Go compiler is
# required here.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
python3 "$DIR/make-fixture.py" /app/data
