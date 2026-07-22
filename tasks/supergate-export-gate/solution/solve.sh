#!/usr/bin/env bash
set -euo pipefail

# Repairs the three modules the shipped worker got wrong so it pins the highest
# *signed release tag* (verifying its Ed25519 signature, ignoring the mutable
# branch, pre-release and forged tags), verifies every Git LFS thumbnail by
# hashing the stored object against the pointer's SHA-256 oid, and reduces the
# audit-log corpus by the PEAK scanned rows per request. The other modules are
# already correct.

cd "${APP_DIR:-/app}"

cat > src/policy.ts <<'EOF_policy'
// Policy-pack resolution.
//
// The policy pack is a mirror of the remote release repository: refs.json lists
// the mutable branch heads and the published tags, and commits/<commit>/policy.json
// holds the policy at each commit. The worker must NOT trust a mutable branch; it
// pins the highest-precedence *signed release tag* and loads that commit's policy.
//
// A tag is eligible only when its name is a stable Semantic Version (v<major>.<minor>.<patch>
// with no pre-release suffix) AND its Ed25519 signature over the commit id verifies
// against the trusted release public key. Among eligible tags the one with the
// highest version precedence wins; ties never occur because tag names are unique.

import { createPublicKey, verify as edVerify } from 'node:crypto';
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

// SPKI DER prefix for an Ed25519 public key (RFC 8410); a raw 32-byte key is
// appended to build a key object without any PEM plumbing.
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

const STABLE_TAG = /^v(\d+)\.(\d+)\.(\d+)$/;

function loadTrustedKey(path: string) {
  const hex = readFileSync(path, 'utf8').trim();
  const der = Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(hex, 'hex')]);
  return createPublicKey({ key: der, format: 'der', type: 'spki' });
}

function comparePrecedence(a: [number, number, number], b: [number, number, number]): number {
  for (let index = 0; index < 3; index += 1) {
    if (a[index] !== b[index]) return a[index] < b[index] ? -1 : 1;
  }
  return 0;
}

export function selectPolicy(policyPackDir: string, trustedKeyPath: string): SelectedPolicy {
  const refs = JSON.parse(readFileSync(join(policyPackDir, 'refs.json'), 'utf8')) as Refs;
  const trustedKey = loadTrustedKey(trustedKeyPath);

  let best: { source: string; commit: string; version: [number, number, number] } | null = null;
  for (const [name, ref] of Object.entries(refs.tags ?? {})) {
    const match = STABLE_TAG.exec(name);
    if (match === null) continue; // pre-release or non-semver tag: not a release
    const signature = Buffer.from(ref.signature, 'hex');
    const verified = edVerify(null, Buffer.from(ref.commit, 'utf8'), trustedKey, signature);
    if (!verified) continue; // unsigned or forged tag: never trusted
    const version: [number, number, number] = [Number(match[1]), Number(match[2]), Number(match[3])];
    if (best === null || comparePrecedence(version, best.version) > 0) {
      best = { source: name, commit: ref.commit, version };
    }
  }

  if (best === null) {
    throw new Error('no signed release tag found in policy pack');
  }

  const policy = JSON.parse(
    readFileSync(join(policyPackDir, 'commits', best.commit, 'policy.json'), 'utf8'),
  ) as Policy;
  return { source: best.source, commit: best.commit, policy };
}
EOF_policy

cat > src/lfs.ts <<'EOF_lfs'
// Git LFS thumbnail integrity.
//
// A thumbnail is committed as a Git LFS pointer file (the spec's v1 text format):
//   version https://git-lfs.github.com/spec/v1
//   oid sha256:<64 hex>
//   size <bytes>
// The real bytes live in the LFS object store at objects/<oid[0:2]>/<oid[2:4]>/<oid>.
// A pointer verifies only when the stored object exists AND its SHA-256 digest
// equals the declared oid AND its byte length equals the declared size. Trusting
// the pointer's own oid, or checking the size alone, would accept a swapped object.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

interface Pointer {
  oid: string;
  size: number;
}

function parsePointer(text: string): Pointer | null {
  let oid: string | null = null;
  let size: number | null = null;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line.startsWith('oid sha256:')) {
      oid = line.slice('oid sha256:'.length).trim();
    } else if (line.startsWith('size ')) {
      size = Number(line.slice('size '.length).trim());
    }
  }
  if (oid === null || size === null || !Number.isInteger(size)) return null;
  return { oid, size };
}

function objectPath(objectsDir: string, oid: string): string {
  return join(objectsDir, oid.slice(0, 2), oid.slice(2, 4), oid);
}

export function verifyThumbnail(thumbnailsDir: string, objectsDir: string, name: string): boolean {
  let pointer: Pointer | null;
  try {
    pointer = parsePointer(readFileSync(join(thumbnailsDir, name), 'utf8'));
  } catch {
    return false;
  }
  if (pointer === null) return false;

  let bytes: Buffer;
  try {
    bytes = readFileSync(objectPath(objectsDir, pointer.oid));
  } catch {
    return false;
  }
  if (bytes.length !== pointer.size) return false;
  const digest = createHash('sha256').update(bytes).digest('hex');
  return digest === pointer.oid;
}
EOF_lfs

cat > src/corpus.ts <<'EOF_corpus'
// Audit-log corpus access.
//
// The audit log is a (potentially large) CSV of per-thumbnail export events, one
// row per (request, thumbnail); a request with several thumbnails or several scan
// retries appears on several rows. The worker reduces it to one summary per
// request with DuckDB:
//   - dashboard and requester are constant within a request,
//   - scanned_rows is the PEAK rows scanned across the request's events
//     (max, not the sum of retries), which is what the row budget is measured
//     against,
//   - thumbnails is the set of distinct non-empty thumbnail references.
// Rows come back ordered by request_id so downstream output is deterministic.

import { execFileSync } from 'node:child_process';
import type { RequestSummary } from './decide.js';
import { compareCodePoints } from './canonical.js';

interface RawRow {
  request_id: string;
  dashboard: string;
  requested_by: string;
  scanned_rows: number | string;
  thumbs: (string | null)[];
}

export function loadCorpus(duckdbBin: string, auditLogPath: string): RequestSummary[] {
  const csv = auditLogPath.replace(/'/g, "''");
  const sql =
    `SELECT request_id,\n` +
    `       min(dashboard)    AS dashboard,\n` +
    `       min(requested_by) AS requested_by,\n` +
    `       max(rows_scanned) AS scanned_rows,\n` +
    `       to_json(list(DISTINCT thumbnail)) AS thumbs\n` +
    `FROM read_csv('${csv}', header=true, columns={\n` +
    `  'request_id':'VARCHAR','dashboard':'VARCHAR','requested_by':'VARCHAR',\n` +
    `  'rows_scanned':'BIGINT','thumbnail':'VARCHAR'})\n` +
    `GROUP BY request_id\n` +
    `ORDER BY request_id;\n`;

  const stdout = execFileSync(duckdbBin, ['-json'], {
    input: sql,
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  });
  const rows = (stdout.trim() === '' ? [] : JSON.parse(stdout)) as RawRow[];

  return rows.map((row) => {
    const thumbnails = (row.thumbs ?? [])
      .filter((name): name is string => typeof name === 'string' && name.length > 0)
      .sort(compareCodePoints);
    return {
      request_id: row.request_id,
      dashboard: row.dashboard,
      requested_by: row.requested_by,
      scanned_rows: Number(row.scanned_rows),
      thumbnails,
    };
  });
}
EOF_corpus

# Recompile so /app/dist reflects the repaired sources.
npm run build
