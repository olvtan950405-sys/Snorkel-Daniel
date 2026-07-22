// Audit-log corpus access.
//
// The audit log is a (potentially large) CSV of per-thumbnail export events, one
// row per (request, thumbnail); a request with several thumbnails or several scan
// retries appears on several rows. The worker reduces it to one summary per
// request with DuckDB. Rows come back ordered by request_id so downstream output
// is deterministic.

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
    `       sum(rows_scanned) AS scanned_rows,\n` +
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
