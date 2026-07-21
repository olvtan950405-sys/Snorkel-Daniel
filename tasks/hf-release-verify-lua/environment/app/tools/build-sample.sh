#!/usr/bin/env bash
# Build the shipped default fixture under /app/data:
#   - a maintainer Ed25519 key pair (only the public key is kept)
#   - a bare "upstream" model remote mirroring a Hugging Face-style LFS repo
#   - the LFS object store
#   - a signed sample release bundle that verifies cleanly
#
# Everything is derived here at image build time; nothing is fetched from the
# network. Commit identity and dates are pinned so the build is reproducible.
set -euo pipefail

DATA=/app/data
WORK="$(mktemp -d)"
export GIT_AUTHOR_NAME=release-bot GIT_AUTHOR_EMAIL=release@example.invalid
export GIT_COMMITTER_NAME=release-bot GIT_COMMITTER_EMAIL=release@example.invalid
export GIT_AUTHOR_DATE="2026-02-01T00:00:00 +0000"
export GIT_COMMITTER_DATE="2026-02-01T00:00:00 +0000"

mkdir -p "$DATA/maintainers" "$DATA/lfs-store" "$DATA/sample-bundle"

# --- maintainer key pair (public key is the trust anchor) ---
openssl genpkey -algorithm ed25519 -out "$WORK/relmaint.key" 2>/dev/null
openssl pkey -in "$WORK/relmaint.key" -pubout -out "$DATA/maintainers/relmaint.pub" 2>/dev/null

# --- the large-file object and its LFS pointer ---
printf 'MINILM-SAMPLE-WEIGHTS-v1-do-not-ship-to-prod' > "$WORK/weights.bin"
OID="$(sha256sum "$WORK/weights.bin" | cut -d' ' -f1)"
SIZE="$(wc -c < "$WORK/weights.bin" | tr -d ' ')"
cp "$WORK/weights.bin" "$DATA/lfs-store/$OID"

# --- upstream model repository (weights.bin holds the LFS pointer) ---
SRC="$WORK/model"
mkdir -p "$SRC"
git -C "$SRC" init -q -b main
printf 'version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %s\n' "$OID" "$SIZE" > "$SRC/weights.bin"
printf '{"architecture":"MiniLM","hidden":384}\n' > "$SRC/config.json"
git -C "$SRC" add -A
git -C "$SRC" commit -q -m "publish sample model"
COMMIT="$(git -C "$SRC" rev-parse HEAD)"
rm -rf "$DATA/model-remote.git"
git clone -q --bare "$SRC" "$DATA/model-remote.git" >/dev/null 2>&1

# --- signed release bundle ---
BUNDLE="$DATA/sample-bundle"
printf 'model_repo = "demo/minilm"\nendpoint = "/embed"\nreplicas = 2\n' > "$BUNDLE/serving.toml"
PAYLOAD="$WORK/payload"
{
  printf '# verifyd lockfile v1\n'
  printf 'repo demo/minilm\n'
  printf 'ref refs/heads/main %s\n' "$COMMIT"
  printf 'lfs weights.bin sha256:%s %s\n' "$OID" "$SIZE"
  printf 'signer relmaint\n'
} > "$PAYLOAD"
openssl pkeyutl -sign -inkey "$WORK/relmaint.key" -rawin -in "$PAYLOAD" -out "$WORK/sig.raw"
SIG="$(openssl base64 -A -in "$WORK/sig.raw")"
cp "$PAYLOAD" "$BUNDLE/deps.lock"
printf 'signature %s\n' "$SIG" >> "$BUNDLE/deps.lock"

rm -rf "$WORK"
echo "sample fixture built: commit=$COMMIT oid=$OID size=$SIZE"
