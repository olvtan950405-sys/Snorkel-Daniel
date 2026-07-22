// supergate entry point: resolve the signed policy pack, load the audit-log
// corpus, decide every export request, and write the decision artifacts.

import { loadConfig } from './config.js';
import { loadCorpus } from './corpus.js';
import { selectPolicy } from './policy.js';
import { verifyThumbnail } from './lfs.js';
import { decideRequest, type Decision } from './decide.js';
import { writeArtifacts } from './report.js';

function main(): void {
  const config = loadConfig();
  const selected = selectPolicy(config.policyPackDir, config.trustedKeyPath);
  const requests = loadCorpus(config.duckdbBin, config.auditLogPath);

  const verifyCache = new Map<string, boolean>();
  const thumbnailVerified = (name: string): boolean => {
    const cached = verifyCache.get(name);
    if (cached !== undefined) return cached;
    const result = verifyThumbnail(config.thumbnailsDir, config.lfsObjectsDir, name);
    verifyCache.set(name, result);
    return result;
  };

  const decisions: Decision[] = requests.map((request) =>
    decideRequest(request, selected.policy, thumbnailVerified),
  );

  writeArtifacts(config.outDir, selected, decisions);
}

try {
  main();
} catch (error: unknown) {
  const message = error instanceof Error ? error.stack ?? error.message : String(error);
  process.stderr.write(`${message}\n`);
  process.exitCode = 1;
}
