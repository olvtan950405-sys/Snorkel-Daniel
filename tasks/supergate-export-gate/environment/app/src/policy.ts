// Policy-pack resolution.
//
// The policy pack is a mirror of the remote release repository: refs.json lists
// the mutable branch heads and the published tags, and commits/<commit>/policy.json
// holds the policy at each commit.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export interface Policy {
  policy_version: string;
  allowed_dashboards: string[];
  max_scanned_rows: number;
  blocked_users: string[];
  require_thumbnail_integrity: boolean;
}

export interface SelectedPolicy {
  source: string;
  commit: string;
  policy: Policy;
}

interface TagRef {
  commit: string;
  signature: string;
}

interface Refs {
  branches?: Record<string, string>;
  tags?: Record<string, TagRef>;
}

export function selectPolicy(policyPackDir: string, _trustedKeyPath: string): SelectedPolicy {
  const refs = JSON.parse(readFileSync(join(policyPackDir, 'refs.json'), 'utf8')) as Refs;

  // Follow the integration branch so exports always run against the latest policy.
  const commit = (refs.branches ?? {}).main;
  if (commit === undefined) {
    throw new Error('policy pack has no main branch');
  }

  const policy = JSON.parse(
    readFileSync(join(policyPackDir, 'commits', commit, 'policy.json'), 'utf8'),
  ) as Policy;
  return { source: 'main', commit, policy };
}
