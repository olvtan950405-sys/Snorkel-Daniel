#!/usr/bin/env node
'use strict';

// oci-trust — signed OCI release admission trust worker.
//
// Reads one incident case and the trusted key ring, prints one canonical JSON decision on
// stdout, and — when a graph path is given — writes the Graphviz DOT trust-evidence graph.
// The behaviour is fixed entirely by docs/trust-contract.md.

const fs = require('fs');

const verifier = require('../src/verifier');
const keyring = require('../src/keyring');
const graph = require('../src/graph');
const { canonicalStringify } = require('../src/canonjson');

function main() {
  const args = process.argv.slice(2);
  if (args.length < 1) {
    process.stderr.write('usage: oci-trust <case.json> [graph.dot]\n');
    process.exit(2);
  }
  const casePath = args[0];
  const graphPath = args.length >= 2 ? args[1] : null;
  const keyringPath = process.env.OCI_TRUST_KEYRING || '/app/data/trusted-keys.json';

  let kase;
  try {
    kase = JSON.parse(fs.readFileSync(casePath, 'utf8'));
  } catch (e) {
    process.stderr.write('cannot read case: ' + e.message + '\n');
    process.exit(1);
  }

  const keys = keyring.load(keyringPath);

  const d = verifier.decide(kase, keys);

  const report = {
    admitted: d.admitted,
    repo: d.repo,
    signer_key_id: d.signer_key_id,
    status: d.status,
    tag: d.tag,
    target_commit: d.target_commit,
  };
  process.stdout.write(canonicalStringify(report) + '\n');

  if (graphPath !== null) {
    fs.writeFileSync(graphPath, graph.buildDot(kase, d.status, d.admitted));
  }
}

main();
