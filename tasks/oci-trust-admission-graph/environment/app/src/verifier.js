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

  // The remote advertises a commit for this tag; the release must be consistent with it.
  const advertised = kase.refs[tag.tag];
  if (advertised !== rel.target_commit) {
    return result('ref_mismatch');
  }

  const attested = kase.attestation[tag.target_commit];
  if (attested === undefined || attested !== rel.image_digest) {
    return result('digest_mismatch');
  }

  if (!hooks.allEnforced(kase.hooks)) {
    return result('missing_hook');
  }

  return result('admitted');
}

module.exports = { decide };
