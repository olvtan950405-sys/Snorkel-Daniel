// Per-request export decision.
//
// A request is approved only when it clears every rule. When more than one rule
// fails, the reported reason is the first failing rule in this fixed priority
// order (see docs/export-gate-spec.md):
//
//   1. dashboard_not_allowed  - dashboard is not in the policy allow-list
//   2. user_blocked           - requester is on the policy block-list
//   3. row_budget_exceeded    - peak scanned rows strictly exceed the budget
//   4. thumbnail_unverified   - a referenced thumbnail fails LFS integrity
//                               (only enforced when the policy requires it)
//
// An approved request carries the reason "approved".

import type { Policy } from './policy.js';

export interface RequestSummary {
  request_id: string;
  dashboard: string;
  requested_by: string;
  scanned_rows: number;
  thumbnails: string[];
}

export interface Decision {
  request_id: string;
  dashboard: string;
  requested_by: string;
  scanned_rows: number;
  thumbnails: string[];
  decision: 'approve' | 'reject';
  reason: string;
}

export function decideRequest(
  request: RequestSummary,
  policy: Policy,
  thumbnailVerified: (name: string) => boolean,
): Decision {
  const base = {
    request_id: request.request_id,
    dashboard: request.dashboard,
    requested_by: request.requested_by,
    scanned_rows: request.scanned_rows,
    thumbnails: request.thumbnails,
  };

  let reason: string | null = null;
  if (!policy.allowed_dashboards.includes(request.dashboard)) {
    reason = 'dashboard_not_allowed';
  } else if (policy.blocked_users.includes(request.requested_by)) {
    reason = 'user_blocked';
  } else if (request.scanned_rows > policy.max_scanned_rows) {
    reason = 'row_budget_exceeded';
  } else if (policy.require_thumbnail_integrity && request.thumbnails.some((name) => !thumbnailVerified(name))) {
    reason = 'thumbnail_unverified';
  }

  if (reason === null) {
    return { ...base, decision: 'approve', reason: 'approved' };
  }
  return { ...base, decision: 'reject', reason };
}
