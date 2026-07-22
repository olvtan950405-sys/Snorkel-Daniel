// Runtime configuration. Every input path, the trusted release key, the DuckDB
// binary and the output directory are overridable so the same worker serves the
// shipped incident fixtures and any other export batch it is pointed at.

export interface Config {
  auditLogPath: string;
  policyPackDir: string;
  lfsObjectsDir: string;
  thumbnailsDir: string;
  trustedKeyPath: string;
  outDir: string;
  duckdbBin: string;
}

function pick(value: string | undefined, fallback: string): string {
  return value !== undefined && value.length > 0 ? value : fallback;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  return {
    auditLogPath: pick(env.AUDIT_LOG_PATH, '/app/data/audit-log.csv'),
    policyPackDir: pick(env.POLICY_PACK_DIR, '/app/remote/policy-pack'),
    lfsObjectsDir: pick(env.LFS_OBJECTS_DIR, '/app/remote/lfs/objects'),
    thumbnailsDir: pick(env.THUMBNAILS_DIR, '/app/data/thumbnails'),
    trustedKeyPath: pick(env.TRUSTED_KEY_PATH, '/app/data/trusted-release.pub'),
    outDir: pick(env.OUTPUT_DIR, '/app/out'),
    duckdbBin: pick(env.DUCKDB_BIN, 'duckdb'),
  };
}
