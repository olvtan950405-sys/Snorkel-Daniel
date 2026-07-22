// Artifact rendering.
//
// Writes, under the output directory:
//   export-decisions.json       (canonical JSON record of every decision)
//   summary.txt                 (deterministic human-readable summary snapshot)
//   rejected/<request_id>.deny  (one quarantine stanza per rejected request)
//
// A request id is a single path segment (letters, digits and dashes), so it maps
// straight onto the block filename.

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { canonicalJson, compareCodePoints } from './canonical.js';
import type { Decision } from './decide.js';
import type { SelectedPolicy } from './policy.js';

function writeFile(outDir: string, relative: string, contents: string): void {
  const full = join(outDir, relative);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, contents);
}

function renderSummary(selected: SelectedPolicy, decisions: Decision[]): string {
  const approved = decisions.filter((d) => d.decision === 'approve').length;
  const rejected = decisions.length - approved;
  const lines = [
    'supergate export gate',
    `Policy: ${selected.source} (${selected.commit}) v${selected.policy.policy_version}`,
    `Requests: ${decisions.length}  Approved: ${approved}  Rejected: ${rejected}`,
    '',
  ];
  for (const decision of decisions) {
    const verdict = decision.decision === 'approve' ? 'APPROVE' : 'REJECT';
    lines.push(`${decision.request_id}  ${verdict}  ${decision.dashboard}  ${decision.reason}`);
  }
  return `${lines.join('\n')}\n`;
}

export function writeArtifacts(outDir: string, selected: SelectedPolicy, decisions: Decision[]): void {
  const ordered = [...decisions].sort((a, b) => compareCodePoints(a.request_id, b.request_id));
  const approved = ordered.filter((d) => d.decision === 'approve').length;

  const report = {
    generated_by: 'supergate',
    policy: {
      source: selected.source,
      commit: selected.commit,
      version: selected.policy.policy_version,
    },
    summary: {
      total: ordered.length,
      approved,
      rejected: ordered.length - approved,
    },
    decisions: ordered,
  };
  writeFile(outDir, 'export-decisions.json', canonicalJson(report));
  writeFile(outDir, 'summary.txt', renderSummary(selected, ordered));

  for (const decision of ordered) {
    if (decision.decision === 'reject') {
      writeFile(
        outDir,
        `rejected/${decision.request_id}.deny`,
        `Request: ${decision.request_id}\nDashboard: ${decision.dashboard}\n` +
          `User: ${decision.requested_by}\nReason: ${decision.reason}\nAction: manual-review\n`,
      );
    }
  }
}
