import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { SqlExecutor } from '../../db/index.ts';
import { logCompilerSecurityEvent } from '../security/logger.ts';
import { resolveContainmentPath, resolvePrivateStorageRoot } from './artifact-store.ts';

export const DEFAULT_ARTIFACT_RETENTION_DAYS = 30;
export const DEFAULT_TEMP_DIR_MAX_AGE_MS = 60 * 60 * 1000;

export interface CompilerCleanupOptions {
  readonly db?: SqlExecutor;
  readonly now?: Date;
  readonly storageDir?: string;
  readonly tempRootDir?: string;
  readonly artifactRetentionDays?: number;
  readonly tempMaxAgeMs?: number;
}

export interface CompilerCleanupSummary {
  readonly deletedArtifacts: number;
  readonly deletedPolicies: number;
  readonly deletedRateLimits: number;
  readonly deletedTempDirs: number;
}

/**
 * Enforces retention bounds across temporary stage directories, private artifact files,
 * expired saved compiler artifacts, and stale rate-limit windows without affecting active data.
 */
export async function purgeStaleCompilerResources(
  options: CompilerCleanupOptions = {},
): Promise<CompilerCleanupSummary> {
  const now = options.now ?? new Date();
  const db =
    options.db ?? (await (await import('../../db/index.ts')).getCompilerDb());
  const storageRoot = resolvePrivateStorageRoot(options.storageDir);
  const retentionDays = options.artifactRetentionDays ?? DEFAULT_ARTIFACT_RETENTION_DAYS;
  const artifactCutoff = new Date(now.getTime() - retentionDays * 24 * 60 * 60 * 1000);
  const tempRoot = options.tempRootDir ?? os.tmpdir();
  const tempCutoffMs = now.getTime() - (options.tempMaxAgeMs ?? DEFAULT_TEMP_DIR_MAX_AGE_MS);

  // 1. Delete expired rate-limit buckets.
  const rateRes = await db.query<{ id: string }>(
    `DELETE FROM compiler_rate_limit_events
     WHERE expires_at <= $1 AND (blocked_until IS NULL OR blocked_until <= $1)
     RETURNING id`,
    [now],
  );

  // 2. Delete expired compiler artifacts from disk first (strictly inside storageRoot) and DB.
  const expiredArtifacts = await db.query<{ id: string; storage_rel_path: string }>(
    `SELECT id, storage_rel_path FROM compiler_artifacts WHERE created_at <= $1`,
    [artifactCutoff],
  );

  let deletedArtifacts = 0;
  for (const row of expiredArtifacts.rows) {
    try {
      const target = resolveContainmentPath(storageRoot, row.storage_rel_path);
      if (fs.existsSync(target)) {
        fs.rmSync(target, { force: true });
      }
    } catch {
      // Never abort full cleanup if a file was already removed.
    }
    const del = await db.query<{ id: string }>(
      `DELETE FROM compiler_artifacts WHERE id = $1 RETURNING id`,
      [row.id],
    );
    deletedArtifacts += del.rows.length;
  }

  // 3. Delete expired compiler policy rows past retention window.
  const deletedPolRes = await db.query<{ id: string }>(
    `DELETE FROM compiler_policies WHERE created_at <= $1 RETURNING id`,
    [artifactCutoff],
  );

  // 4. Clean stale compiler temporary stage directories (`compiler-stage-*`).
  let deletedTempDirs = 0;
  if (fs.existsSync(tempRoot)) {
    for (const entry of fs.readdirSync(tempRoot, { withFileTypes: true })) {
      if (entry.isDirectory() && entry.name.startsWith('compiler-stage-')) {
        const candidate = path.join(tempRoot, entry.name);
        try {
          const stat = fs.statSync(candidate);
          if (stat.mtimeMs <= tempCutoffMs) {
            fs.rmSync(candidate, { recursive: true, force: true });
            deletedTempDirs += 1;
          }
        } catch {
          // Ignore races on concurrent cleanup.
        }
      }
    }
  }

  const summary: CompilerCleanupSummary = {
    deletedArtifacts,
    deletedPolicies: deletedPolRes.rows.length,
    deletedRateLimits: rateRes.rows.length,
    deletedTempDirs,
  };

  await db
    .query(
      `INSERT INTO compiler_audit_events (id, actor_user_id, event_type, outcome, request_id, reason_code, created_at)
       VALUES ($1, NULL, 'COMPILER_CLEANUP_COMPLETED', 'success', $2, $3, NOW())`,
      [
        crypto.randomUUID(),
        crypto.randomUUID(),
        `artifacts=${summary.deletedArtifacts},temp=${summary.deletedTempDirs}`,
      ],
    )
    .catch(() => {});

  logCompilerSecurityEvent('info', 'COMPILER_CLEANUP_COMPLETED', { ...summary });
  return summary;
}
