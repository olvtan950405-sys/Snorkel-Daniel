#!/usr/bin/env bash
set -euo pipefail

# Repairs the five modules the half-finished rewrite left wrong:
#   - canonical.js : bind the signed target_commit into the canonical tag string, so a tag
#                    moved to a different commit after signing no longer verifies.
#   - keyring.js   : treat a key as usable only while its status is `active`, so a
#                    rolled-over (retired/revoked) signer is rejected.
#   - verifier.js  : trust the signed tag, not the mutable remote ref — require the release
#                    repo/tag/commit and the remote ref to all match the signed target.
#   - hooks.js     : require every mandatory server-side hook to be installed and enabled.
#   - graph.js     : emit the full six-node, five-edge trust-evidence graph.
# release.js, edcrypto.js, canonjson.js, and bin/oci-trust.js are already correct.

cd "${APP_DIR:-/app}"

cat > src/canonical.js <<'EOF_canonical'
'use strict';

// The canonical tag string an Ed25519 signature covers.
//
// The signature must cover the exact signed tag so that a tag moved to a different commit
// after signing no longer verifies. The exact line layout is fixed by
// docs/trust-contract.md.

function canonicalTag(tag) {
  return 'oci-trust-tag-v1\n'
    + tag.repo + '\n'
    + tag.tag + '\n'
    + tag.target_commit + '\n'
    + tag.signer_key_id + '\n';
}

module.exports = { canonicalTag };
EOF_canonical

cat > src/keyring.js <<'EOF_keyring'
'use strict';

// Trusted signer key-ring lookup (see docs/trust-contract.md).
//
// A tag names a signer_key_id; the matching key-ring entry holds the raw Ed25519 public
// key (hex) and the key's status. A key is usable for verification only while it is active
// — after a rollover a retired or revoked key must no longer admit a release.

const fs = require('fs');

function load(path) {
  const raw = fs.readFileSync(path, 'utf8');
  const doc = JSON.parse(raw);
  const keys = (doc && Array.isArray(doc.keys)) ? doc.keys : [];
  return keys;
}

function lookup(keys, keyId) {
  for (const entry of keys) {
    if (entry && entry.key_id === keyId) {
      return {
        publicKeyHex: typeof entry.public_key === 'string' ? entry.public_key : '',
        active: entry.status === 'active',
      };
    }
  }
  return null;
}

module.exports = { load, lookup };
EOF_keyring

cat > src/hooks.js <<'EOF_hooks'
'use strict';

// Required server-side repository hooks (see docs/trust-contract.md).
//
// The repository is trusted only when every required hook is installed and enabled. A
// missing or disabled hook means server-side enforcement is off and the repository must
// not admit a release.

const REQUIRED = ['pre-receive', 'update'];

function allEnforced(hooks) {
  if (hooks === null || typeof hooks !== 'object') return false;
  for (const name of REQUIRED) {
    const h = hooks[name];
    if (h === null || typeof h !== 'object') return false;
    if (h.installed !== true || h.enabled !== true) return false;
  }
  return true;
}

module.exports = { allEnforced, REQUIRED };
EOF_hooks

cat > src/verifier.js <<'EOF_verifier'
'use strict';

// The OCI release admission trust decision.
//
// Applies the decision rules of docs/trust-contract.md, in order, to one incident case
// against the trusted key ring, and returns the decision (status, the admitted flag, and
// the echoed evidence fields).

const release = require('./release');
const keyring = require('./keyring');
const canonical = require('./canonical');
const edcrypto = require('./edcrypto');
const hooks = require('./hooks');

function str(v) {
  return typeof v === 'string' ? v : '';
}

function decide(kase, keys) {
  const tag = (kase && typeof kase === 'object') ? (kase.tag || {}) : {};
  const rel = (kase && typeof kase === 'object') ? (kase.release || {}) : {};

  const echo = {
    repo: str(rel.repo),
    signer_key_id: str(tag.signer_key_id),
    tag: str(rel.tag),
    target_commit: str(tag.target_commit),
  };

  const result = (status) => Object.assign({ status, admitted: status === 'admitted' }, echo);

  if (!release.wellFormed(kase)) {
    return result('malformed');
  }

  const key = keyring.lookup(keys, tag.signer_key_id);
  if (key === null) {
    return result('unknown_signer');
  }
  if (!key.active) {
    return result('revoked_signer');
  }

  const message = canonical.canonicalTag(tag);
  if (!edcrypto.verify(key.publicKeyHex, message, tag.signature)) {
    return result('bad_tag_signature');
  }

  // The signed tag is authoritative: the release claim and the mutable remote ref must
  // both match the signed target, never the other way round.
  const refs = kase.refs;
  if (!(rel.repo === tag.repo
        && rel.tag === tag.tag
        && rel.target_commit === tag.target_commit
        && Object.prototype.hasOwnProperty.call(refs, tag.tag)
        && refs[tag.tag] === tag.target_commit)) {
    return result('ref_mismatch');
  }

  const attestation = kase.attestation;
  if (!Object.prototype.hasOwnProperty.call(attestation, tag.target_commit)
      || attestation[tag.target_commit] !== rel.image_digest) {
    return result('digest_mismatch');
  }

  if (!hooks.allEnforced(kase.hooks)) {
    return result('missing_hook');
  }

  return result('admitted');
}

module.exports = { decide };
EOF_verifier

cat > src/graph.js <<'EOF_graph'
'use strict';

// The Graphviz DOT trust-evidence graph (see docs/trust-contract.md).
//
// The graph has a fixed topology of six nodes and five edges, so that a rendering which
// drops any of the trust evidence (the signer, the commit binding, the attested image) is
// detectable. Labels are derived from the case.

function dotEscape(s) {
  return String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function str(v) {
  return typeof v === 'string' ? v : '';
}

function buildDot(kase, status, admitted) {
  const release = (kase && typeof kase === 'object') ? (kase.release || {}) : {};
  const tag = (kase && typeof kase === 'object') ? (kase.tag || {}) : {};

  const repo = str(release.repo);
  const tagName = str(release.tag);
  const commit = str(tag.target_commit);
  const signer = str(tag.signer_key_id);

  const releaseLabel = repo + '@' + tagName;
  const tagLabel = 'tag ' + tagName;
  const signerLabel = signer !== '' ? signer : '-';
  const commitLabel = commit !== '' ? commit.slice(0, 12) : '-';
  const imageLabel = str(release.image_digest) !== '' ? str(release.image_digest) : '-';
  const color = admitted ? 'green' : 'red';

  const lines = [];
  lines.push('digraph trust {');
  lines.push('  rankdir=LR;');
  lines.push('  node [shape=box];');
  lines.push('  "release" [label="' + dotEscape(releaseLabel) + '"];');
  lines.push('  "signed_tag" [label="' + dotEscape(tagLabel) + '"];');
  lines.push('  "signer" [label="' + dotEscape(signerLabel) + '"];');
  lines.push('  "commit" [label="' + dotEscape(commitLabel) + '"];');
  lines.push('  "image" [label="' + dotEscape(imageLabel) + '"];');
  lines.push('  "decision" [label="' + dotEscape(status) + '", style=filled, fillcolor="' + color + '"];');
  lines.push('  "release" -> "signed_tag" [label="claims"];');
  lines.push('  "signed_tag" -> "signer" [label="signed_by"];');
  lines.push('  "signed_tag" -> "commit" [label="targets"];');
  lines.push('  "commit" -> "image" [label="attested"];');
  lines.push('  "image" -> "decision" [label="verdict"];');
  lines.push('}');
  return lines.join('\n') + '\n';
}

module.exports = { buildDot };
EOF_graph

# Check the repaired tree so a stray syntax error is caught here too.
make -C "${APP_DIR:-/app}"
