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

  const releaseLabel = repo + '@' + tagName;
  const tagLabel = 'tag ' + tagName;
  const commitLabel = commit !== '' ? commit.slice(0, 12) : '-';
  const imageLabel = str(release.image_digest) !== '' ? str(release.image_digest) : '-';
  const color = admitted ? 'green' : 'red';

  const lines = [];
  lines.push('digraph trust {');
  lines.push('  rankdir=LR;');
  lines.push('  node [shape=box];');
  lines.push('  "release" [label="' + dotEscape(releaseLabel) + '"];');
  lines.push('  "signed_tag" [label="' + dotEscape(tagLabel) + '"];');
  lines.push('  "commit" [label="' + dotEscape(commitLabel) + '"];');
  lines.push('  "image" [label="' + dotEscape(imageLabel) + '"];');
  lines.push('  "decision" [label="' + dotEscape(status) + '", style=filled, fillcolor="' + color + '"];');
  lines.push('  "release" -> "signed_tag" [label="claims"];');
  lines.push('  "signed_tag" -> "commit" [label="targets"];');
  lines.push('  "image" -> "decision" [label="verdict"];');
  lines.push('}');
  return lines.join('\n') + '\n';
}

module.exports = { buildDot };
