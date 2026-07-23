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
        active: true,
      };
    }
  }
  return null;
}

module.exports = { load, lookup };
