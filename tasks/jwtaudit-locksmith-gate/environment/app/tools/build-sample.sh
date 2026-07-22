#!/usr/bin/env bash
# Build the shipped default fixture under /app/data (JWKS, tokens, sealed leases, and
# the lease key). The heavy lifting is in make-fixture.py; RSA key generation and
# RS256 signing use openssl. Nothing is fetched from the network and no Go compiler is
# required here.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
python3 "$DIR/make-fixture.py" /app/data
