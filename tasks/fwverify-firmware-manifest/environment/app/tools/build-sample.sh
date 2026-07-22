#!/usr/bin/env bash
# Build the shipped default fixture under /app/data:
#   - a release Ed25519 key pair (only the public key is kept),
#   - a device state file, and
#   - a signed sample bundle that verifies cleanly.
# Everything is derived here at image build time; nothing is fetched from the
# network, and no compiler is required.
set -euo pipefail

DATA=/app/data
WORK="$(mktemp -d)"
mkdir -p "$DATA/maintainers" "$DATA/sample-bundle"

# Release key pair (public key is the trust anchor).
openssl genpkey -algorithm ed25519 -out "$WORK/relkey.key" 2>/dev/null
openssl pkey -in "$WORK/relkey.key" -pubout -out "$DATA/maintainers/relkey.pub" 2>/dev/null

# Device is currently on 1.5.0.
printf 'installed 1.5.0\n' > "$DATA/device-state"

# One component image; pin it by digest and size.
BUNDLE="$DATA/sample-bundle"
printf 'BOOT-IMAGE-SAMPLE-v2-not-for-production' > "$BUNDLE/boot.img"
OID="$(sha256sum "$BUNDLE/boot.img" | cut -d' ' -f1)"
SIZE="$(wc -c < "$BUNDLE/boot.img" | tr -d ' ')"
printf 'fwverify sample release 2.0.0\n' > "$BUNDLE/release-notes.txt"

PAYLOAD="$WORK/payload"
{
  printf '# fwverify manifest v1\n'
  printf 'version 2.0.0\n'
  printf 'min_from 1.0.0\n'
  printf 'component boot.img boot.img sha256:%s %s\n' "$OID" "$SIZE"
  printf 'signer relkey\n'
} > "$PAYLOAD"
openssl pkeyutl -sign -inkey "$WORK/relkey.key" -rawin -in "$PAYLOAD" -out "$WORK/sig.raw"
SIG="$(openssl base64 -A -in "$WORK/sig.raw")"
cp "$PAYLOAD" "$BUNDLE/manifest"
printf 'signature %s\n' "$SIG" >> "$BUNDLE/manifest"

rm -rf "$WORK"
echo "sample fixture built: oid=$OID size=$SIZE"
