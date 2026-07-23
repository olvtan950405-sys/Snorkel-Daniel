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
    + tag.signer_key_id + '\n';
}

module.exports = { canonicalTag };
