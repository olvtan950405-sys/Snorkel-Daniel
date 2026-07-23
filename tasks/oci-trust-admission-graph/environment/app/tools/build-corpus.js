#!/usr/bin/env node
'use strict';

// Builds the mirrored incident corpus and the trusted key ring under /app/data at image
// build time. This generator is independent of the worker: it signs a tag with a freshly
// generated Ed25519 key and writes a self-consistent case that a correct worker admits.
// The shipped worker is mid-repair and does not admit it; repairing the worker is the task.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DATA = process.env.OCI_TRUST_DATA || '/app/data';

function rawPublicHex(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  return Buffer.from(jwk.x, 'base64url').toString('hex');
}

function canonicalTag(tag) {
  return 'oci-trust-tag-v1\n'
    + tag.repo + '\n'
    + tag.tag + '\n'
    + tag.target_commit + '\n'
    + tag.signer_key_id + '\n';
}

function main() {
  const active = crypto.generateKeyPairSync('ed25519');
  const retired = crypto.generateKeyPairSync('ed25519');

  const keyring = {
    keys: [
      {
        key_id: 'release-signer-2026',
        algorithm: 'ed25519',
        public_key: rawPublicHex(active.publicKey),
        status: 'active',
      },
      {
        key_id: 'release-signer-2025',
        algorithm: 'ed25519',
        public_key: rawPublicHex(retired.publicKey),
        status: 'retired',
      },
    ],
  };

  const repo = 'acme/checkout-api';
  const tagName = 'v3.4.1';
  const commit = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';
  const digest = 'sha256:1111111111111111111111111111111111111111111111111111111111111111';

  const tag = {
    repo: repo,
    tag: tagName,
    target_commit: commit,
    signer_key_id: 'release-signer-2026',
  };
  const sig = crypto.sign(null, Buffer.from(canonicalTag(tag), 'utf8'), active.privateKey);
  tag.signature = sig.toString('hex');

  const kase = {
    release: {
      repo: repo,
      tag: tagName,
      target_commit: commit,
      image_digest: digest,
    },
    tag: tag,
    refs: { [tagName]: commit },
    attestation: { [commit]: digest },
    hooks: {
      'pre-receive': { installed: true, enabled: true },
      'update': { installed: true, enabled: true },
      'post-receive': { installed: true, enabled: false },
    },
  };

  fs.mkdirSync(path.join(DATA, 'cases', 'sample'), { recursive: true });
  fs.writeFileSync(path.join(DATA, 'trusted-keys.json'), JSON.stringify(keyring, null, 2) + '\n');
  fs.writeFileSync(path.join(DATA, 'cases', 'sample', 'case.json'), JSON.stringify(kase, null, 2) + '\n');

  process.stdout.write('corpus written to ' + DATA + '\n');
}

main();
