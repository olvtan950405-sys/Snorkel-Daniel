#!/usr/bin/env bash
# Build the shipped default fixture under /app/data:
#   - a release Ed25519 key pair (only the public key is kept),
#   - a builder allowlist,
#   - a production state file, and
#   - a signed sample bundle that promotes cleanly.
# Everything is derived here at image build time; nothing is fetched from the
# network, and no compiler is required.
set -euo pipefail

DATA=/app/data
WORK="$(mktemp -d)"
mkdir -p "$DATA/keystore" "$DATA/sample-bundle"

# Release key pair (public key is the trust anchor).
openssl genpkey -algorithm ed25519 -out "$WORK/relkey.key" 2>/dev/null
openssl pkey -in "$WORK/relkey.key" -pubout -out "$DATA/keystore/relkey.pub" 2>/dev/null

# Trusted build systems.
cat > "$DATA/allowed-builders" <<'EOF'
# Build systems permitted to ship to production.
https://ci.acme.example/prod-builder@v1
EOF

# Production is currently on 1.5.0.
printf 'promoted 1.5.0\n' > "$DATA/promoted-state"

# One artifact; pin it by digest and size.
BUNDLE="$DATA/sample-bundle"
printf 'RELEASE-ARTIFACT-SAMPLE-v2-not-for-production' > "$BUNDLE/app.tar"
OID="$(sha256sum "$BUNDLE/app.tar" | cut -d' ' -f1)"
SIZE="$(wc -c < "$BUNDLE/app.tar" | tr -d ' ')"
printf 'provgate sample release 2.0.0\n' > "$BUNDLE/release-notes.txt"

PAYLOAD="$WORK/payload"
{
  printf '# provgate provenance v1\n'
  printf 'builder https://ci.acme.example/prod-builder@v1\n'
  printf 'source_version 2.0.0\n'
  printf 'min_promoted 1.0.0\n'
  printf 'artifact app.tar app.tar sha256:%s %s\n' "$OID" "$SIZE"
  printf 'signer relkey\n'
} > "$PAYLOAD"
openssl pkeyutl -sign -inkey "$WORK/relkey.key" -rawin -in "$PAYLOAD" -out "$WORK/sig.raw"
SIG="$(openssl base64 -A -in "$WORK/sig.raw")"
cp "$PAYLOAD" "$BUNDLE/provenance"
printf 'signature %s\n' "$SIG" >> "$BUNDLE/provenance"

rm -rf "$WORK"
echo "sample fixture built: oid=$OID size=$SIZE"
