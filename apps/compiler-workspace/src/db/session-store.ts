import type { SessionValidationStore, StoredSessionRecord } from '@passkey-auth/auth-session';
import { getCompilerDb, newUuid } from './index.ts';

export interface SavedPolicyRecord {
  readonly id: string;
  readonly ownerUserId: string;
  readonly name: string;
  readonly rulesSummaryJson: string;
  readonly artifactId: string | null;
  readonly createdAt: string;
}

export interface StoredArtifactRecord {
  readonly id: string;
  readonly ownerUserId: string;
  readonly policyId: string;
  readonly storageRelPath: string;
  readonly cppSizeBytes: number;
  readonly sha256Hex: string;
  readonly createdAt: string;
}

export interface CompilerAuditInput {
  readonly actorUserId?: string | null;
  readonly eventType: string;
  readonly outcome: 'success' | 'failure' | 'blocked';
  readonly resourceId?: string | null;
  readonly requestId: string;
  readonly reasonCode?: string | null;
}

export interface SafeCompilerAuditRow {
  readonly id: string;
  readonly eventType: string;
  readonly outcome: string;
  readonly resourceId: string | null;
  readonly reasonCode: string | null;
  readonly createdAt: string;
}

export interface AdminDiagnosticsSummary {
  readonly totalPolicies: number;
  readonly totalArtifacts: number;
  readonly blockedSecurityEvents: number;
  readonly recentEvents: SafeCompilerAuditRow[];
}

export interface CompilerRunStageInput {
  readonly stageName: string;
  readonly payload: unknown;
  readonly sizeBytes: number;
}

export interface CompilerRunStageIndexItem {
  readonly stageName: string;
  readonly sizeBytes: number;
  readonly createdAt: string;
  readonly fetchUrl: string;
}

export interface SavedCompilerRunRecord {
  readonly id: string;
  readonly ownerUserId: string;
  readonly policyId: string | null;
  readonly artifactId: string | null;
  readonly policyName: string;
  readonly policySha256: string;
  readonly dslSource: string | null;
  readonly ok: boolean;
  readonly blockedAt: string | null;
  readonly metricsJson: string;
  readonly durationsJson: string;
  readonly createdAt: string;
  readonly completedAt: string;
}

export interface SavedCompilerRunStageRecord {
  readonly runId: string;
  readonly stageName: string;
  readonly sizeBytes: number;
  readonly createdAt: string;
  readonly payload: unknown;
}

export interface DeletedCompilerRunInfo {
  readonly runId: string;
  readonly policyId: string | null;
  readonly artifactId: string | null;
  readonly storageRelPath: string | null;
  readonly canDeleteArtifact: boolean;
  readonly canDeletePolicy: boolean;
}

export const compilerSessionStore: SessionValidationStore = {
  async findSessionByTokenHash(tokenHash: string): Promise<StoredSessionRecord | null> {
    const db = await getCompilerDb();
    const res = await db.query<{
      session_id: string;
      user_id: string;
      user_status: string;
      role: string | null;
      auth_time: string | Date;
      last_seen_at: string | Date;
      expires_at: string | Date;
      absolute_expires_at: string | Date;
      revoked_at: string | Date | null;
    }>(
      `SELECT
        s.id AS session_id,
        s.user_id,
        u.status AS user_status,
        r.role AS role,
        s.auth_time,
        s.last_seen_at,
        s.expires_at,
        s.absolute_expires_at,
        s.revoked_at
      FROM opaque_sessions s
      INNER JOIN users u ON s.user_id = u.id
      LEFT JOIN compiler_user_roles r ON u.id = r.user_id
      WHERE s.token_hash = $1
      LIMIT 1`,
      [tokenHash],
    );

    const row = res.rows[0];
    if (!row) {
      return null;
    }

    return {
      sessionId: row.session_id,
      userId: row.user_id,
      userStatus: row.user_status,
      role: row.role,
      authTime: new Date(row.auth_time),
      lastSeenAt: new Date(row.last_seen_at),
      expiresAt: new Date(row.expires_at),
      absoluteExpiresAt: new Date(row.absolute_expires_at),
      revokedAt: row.revoked_at ? new Date(row.revoked_at) : null,
    };
  },

  async touchSession(sessionId: string, lastSeenAt: Date, nextExpiresAt: Date): Promise<void> {
    const db = await getCompilerDb();
    await db.query(
      `UPDATE opaque_sessions SET last_seen_at = $1, expires_at = $2 WHERE id = $3 AND revoked_at IS NULL`,
      [lastSeenAt, nextExpiresAt, sessionId],
    );
  },
};

export async function getUserDisplayName(userId: string): Promise<string | null> {
  const db = await getCompilerDb();
  const res = await db.query<{ display_name: string }>(
    `SELECT display_name FROM users WHERE id = $1 AND status = 'active' LIMIT 1`,
    [userId],
  );
  return res.rows[0]?.display_name ?? null;
}

export async function revokeSessionByTokenHash(
  tokenHash: string,
  revokedAt: Date,
): Promise<boolean> {
  const db = await getCompilerDb();
  const res = await db.query<{ id: string }>(
    `UPDATE opaque_sessions SET revoked_at = $1 WHERE token_hash = $2 AND revoked_at IS NULL RETURNING id`,
    [revokedAt, tokenHash],
  );
  return res.rows.length > 0;
}

export interface CompilerWorkspaceRepository {
  savePolicyAndArtifact(input: {
    policyId: string;
    artifactId: string;
    ownerUserId: string;
    name: string;
    dslSource: string;
    rulesSummaryJson: string;
    storageRelPath: string;
    cppSizeBytes: number;
    sha256Hex: string;
  }): Promise<SavedPolicyRecord>;
  listPoliciesForOwner(ownerUserId: string): Promise<SavedPolicyRecord[]>;
  findArtifactById(artifactId: string): Promise<StoredArtifactRecord | null>;
  listAuditEventsForActor(actorUserId: string, limit?: number): Promise<SafeCompilerAuditRow[]>;
  getAdminDiagnostics(): Promise<AdminDiagnosticsSummary>;
  recordAuditEvent(input: CompilerAuditInput): Promise<void>;
  saveCompilerRun(input: {
    runId: string;
    ownerUserId: string;
    policyId?: string | null;
    artifactId?: string | null;
    policyName: string;
    policySha256: string;
    dslSource: string;
    ok: boolean;
    blockedAt?: string | null;
    metricsJson: string;
    durationsJson: string;
    stageEntries: readonly CompilerRunStageInput[];
    createdAt: Date;
    completedAt: Date;
  }): Promise<SavedCompilerRunRecord>;
  listCompilerRunsForOwner(
    ownerUserId: string,
    opts?: { limit?: number; cursor?: { createdAt: Date; id: string } | null },
  ): Promise<{ runs: SavedCompilerRunRecord[]; hasMore: boolean }>;
  findCompilerRunForOwner(
    runId: string,
    ownerUserId: string,
  ): Promise<{ run: SavedCompilerRunRecord; stages: CompilerRunStageIndexItem[] } | null>;
  findCompilerRunStageForOwner(
    runId: string,
    ownerUserId: string,
    stageName: string,
  ): Promise<
    | { status: 'ok'; stage: SavedCompilerRunStageRecord }
    | { status: 'run_not_found' }
    | { status: 'stage_not_found' }
  >;
  saveCompilerRunStageForOwner(
    runId: string,
    ownerUserId: string,
    stage: CompilerRunStageInput,
  ): Promise<CompilerRunStageIndexItem | null>;
  deleteCompilerRunForOwner(
    runId: string,
    ownerUserId: string,
  ): Promise<DeletedCompilerRunInfo | null>;
}

export const postgresCompilerRepository: CompilerWorkspaceRepository = {
  async savePolicyAndArtifact(input): Promise<SavedPolicyRecord> {
    const db = await getCompilerDb();
    const now = new Date();
    await db.query(
      `INSERT INTO compiler_artifacts (id, owner_user_id, policy_id, storage_rel_path, cpp_size_bytes, sha256_hex, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        input.artifactId,
        input.ownerUserId,
        input.policyId,
        input.storageRelPath,
        input.cppSizeBytes,
        input.sha256Hex,
        now,
      ],
    );

    const res = await db.query<{
      id: string;
      owner_user_id: string;
      name: string;
      rules_summary_json: string;
      artifact_id: string | null;
      created_at: string | Date;
    }>(
      `INSERT INTO compiler_policies (id, owner_user_id, name, dsl_source, rules_summary_json, artifact_id, created_at, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
       RETURNING id, owner_user_id, name, rules_summary_json, artifact_id, created_at`,
      [
        input.policyId,
        input.ownerUserId,
        input.name,
        input.dslSource,
        input.rulesSummaryJson,
        input.artifactId,
        now,
      ],
    );

    const row = res.rows[0]!;
    return {
      id: row.id,
      ownerUserId: row.owner_user_id,
      name: row.name,
      rulesSummaryJson: row.rules_summary_json,
      artifactId: row.artifact_id,
      createdAt: new Date(row.created_at).toISOString(),
    };
  },

  async listPoliciesForOwner(ownerUserId: string): Promise<SavedPolicyRecord[]> {
    const db = await getCompilerDb();
    const res = await db.query<{
      id: string;
      owner_user_id: string;
      name: string;
      rules_summary_json: string;
      artifact_id: string | null;
      created_at: string | Date;
    }>(
      `SELECT id, owner_user_id, name, rules_summary_json, artifact_id, created_at
       FROM compiler_policies
       WHERE owner_user_id = $1
       ORDER BY created_at DESC
       LIMIT 25`,
      [ownerUserId],
    );

    return res.rows.map((row) => ({
      id: row.id,
      ownerUserId: row.owner_user_id,
      name: row.name,
      rulesSummaryJson: row.rules_summary_json,
      artifactId: row.artifact_id,
      createdAt: new Date(row.created_at).toISOString(),
    }));
  },

  async findArtifactById(artifactId: string): Promise<StoredArtifactRecord | null> {
    const db = await getCompilerDb();
    const res = await db.query<{
      id: string;
      owner_user_id: string;
      policy_id: string;
      storage_rel_path: string;
      cpp_size_bytes: number;
      sha256_hex: string;
      created_at: string | Date;
    }>(
      `SELECT id, owner_user_id, policy_id, storage_rel_path, cpp_size_bytes, sha256_hex, created_at
       FROM compiler_artifacts
       WHERE id = $1
       LIMIT 1`,
      [artifactId],
    );
    const row = res.rows[0];
    if (!row) {
      return null;
    }
    return {
      id: row.id,
      ownerUserId: row.owner_user_id,
      policyId: row.policy_id,
      storageRelPath: row.storage_rel_path,
      cppSizeBytes: row.cpp_size_bytes,
      sha256Hex: row.sha256_hex,
      createdAt: new Date(row.created_at).toISOString(),
    };
  },

  async listAuditEventsForActor(actorUserId: string, limit = 15): Promise<SafeCompilerAuditRow[]> {
    const db = await getCompilerDb();
    const res = await db.query<{
      id: string;
      event_type: string;
      outcome: string;
      resource_id: string | null;
      reason_code: string | null;
      created_at: string | Date;
    }>(
      `SELECT id, event_type, outcome, resource_id, reason_code, created_at
       FROM compiler_audit_events
       WHERE actor_user_id = $1
       ORDER BY created_at DESC
       LIMIT $2`,
      [actorUserId, limit],
    );

    return res.rows.map((r) => ({
      id: r.id,
      eventType: r.event_type,
      outcome: r.outcome,
      resourceId: r.resource_id,
      reasonCode: r.reason_code,
      createdAt: new Date(r.created_at).toISOString(),
    }));
  },

  async getAdminDiagnostics(): Promise<AdminDiagnosticsSummary> {
    const db = await getCompilerDb();
    const polCount = await db.query<{ c: string | number }>(
      `SELECT COUNT(*) AS c FROM compiler_policies`,
    );
    const artCount = await db.query<{ c: string | number }>(
      `SELECT COUNT(*) AS c FROM compiler_artifacts`,
    );
    const blockedCount = await db.query<{ c: string | number }>(
      `SELECT COUNT(*) AS c FROM compiler_audit_events WHERE outcome = 'blocked'`,
    );
    const recent = await db.query<{
      id: string;
      event_type: string;
      outcome: string;
      resource_id: string | null;
      reason_code: string | null;
      created_at: string | Date;
    }>(
      `SELECT id, event_type, outcome, resource_id, reason_code, created_at
       FROM compiler_audit_events
       ORDER BY created_at DESC
       LIMIT 20`,
    );

    return {
      totalPolicies: Number(polCount.rows[0]?.c ?? 0),
      totalArtifacts: Number(artCount.rows[0]?.c ?? 0),
      blockedSecurityEvents: Number(blockedCount.rows[0]?.c ?? 0),
      recentEvents: recent.rows.map((r) => ({
        id: r.id,
        eventType: r.event_type,
        outcome: r.outcome,
        resourceId: r.resource_id,
        reasonCode: r.reason_code,
        createdAt: new Date(r.created_at).toISOString(),
      })),
    };
  },

  async recordAuditEvent(input: CompilerAuditInput): Promise<void> {
    const db = await getCompilerDb();
    await db.query(
      `INSERT INTO compiler_audit_events (id, actor_user_id, event_type, outcome, resource_id, request_id, reason_code, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())`,
      [
        newUuid(),
        input.actorUserId ?? null,
        input.eventType,
        input.outcome,
        input.resourceId ?? null,
        input.requestId,
        input.reasonCode ?? null,
      ],
    );
  },

  async saveCompilerRun(input): Promise<SavedCompilerRunRecord> {
    const db = await getCompilerDb();
    const res = await db.query<{
      id: string;
      owner_user_id: string;
      policy_id: string | null;
      artifact_id: string | null;
      policy_name: string;
      policy_sha256: string;
      dsl_source: string | null;
      ok: boolean;
      blocked_at: string | null;
      metrics_json: string;
      durations_json: string;
      created_at: string | Date;
      completed_at: string | Date;
    }>(
      `INSERT INTO compiler_runs (
         id, owner_user_id, policy_id, artifact_id, policy_name, policy_sha256, dsl_source,
         ok, blocked_at, metrics_json, stages_json, telemetry_json, durations_json, created_at, completed_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, '{}', '[]', $11, $12, $13)
       RETURNING id, owner_user_id, policy_id, artifact_id, policy_name, policy_sha256, dsl_source,
                 ok, blocked_at, metrics_json, durations_json, created_at, completed_at`,
      [
        input.runId,
        input.ownerUserId,
        input.policyId ?? null,
        input.artifactId ?? null,
        input.policyName,
        input.policySha256,
        input.dslSource,
        input.ok,
        input.blockedAt ?? null,
        input.metricsJson,
        input.durationsJson,
        input.createdAt,
        input.completedAt,
      ],
    );

    for (const entry of input.stageEntries) {
      await db.query(
        `INSERT INTO compiler_run_stages (run_id, stage_name, payload, size_bytes, created_at)
         VALUES ($1, $2, $3::jsonb, $4, $5)
         ON CONFLICT (run_id, stage_name) DO UPDATE
         SET payload = EXCLUDED.payload, size_bytes = EXCLUDED.size_bytes`,
        [input.runId, entry.stageName, JSON.stringify(entry.payload), entry.sizeBytes, input.createdAt],
      );
    }

    const row = res.rows[0]!;
    return {
      id: row.id,
      ownerUserId: row.owner_user_id,
      policyId: row.policy_id,
      artifactId: row.artifact_id,
      policyName: row.policy_name,
      policySha256: row.policy_sha256,
      dslSource: row.dsl_source,
      ok: Boolean(row.ok),
      blockedAt: row.blocked_at,
      metricsJson: row.metrics_json,
      durationsJson: row.durations_json,
      createdAt: new Date(row.created_at).toISOString(),
      completedAt: new Date(row.completed_at).toISOString(),
    };
  },

  async listCompilerRunsForOwner(
    ownerUserId: string,
    opts?: { limit?: number; cursor?: { createdAt: Date; id: string } | null },
  ): Promise<{ runs: SavedCompilerRunRecord[]; hasMore: boolean }> {
    const db = await getCompilerDb();
    const limit = Math.max(1, Math.min(50, opts?.limit ?? 20));
    const fetchLimit = limit + 1;

    type RunRow = {
      id: string;
      owner_user_id: string;
      policy_id: string | null;
      artifact_id: string | null;
      policy_name: string;
      policy_sha256: string;
      dsl_source: string | null;
      ok: boolean;
      blocked_at: string | null;
      metrics_json: string;
      durations_json: string;
      created_at: string | Date;
      completed_at: string | Date;
    };

    const res = opts?.cursor
      ? await db.query<RunRow>(
          `SELECT id, owner_user_id, policy_id, artifact_id, policy_name, policy_sha256, dsl_source,
                  ok, blocked_at, metrics_json, durations_json, created_at, completed_at
           FROM compiler_runs
           WHERE owner_user_id = $1
             AND (created_at < $2 OR (created_at = $2 AND id < $3))
           ORDER BY created_at DESC, id DESC
           LIMIT $4`,
          [ownerUserId, opts.cursor.createdAt, opts.cursor.id, fetchLimit],
        )
      : await db.query<RunRow>(
          `SELECT id, owner_user_id, policy_id, artifact_id, policy_name, policy_sha256, dsl_source,
                  ok, blocked_at, metrics_json, durations_json, created_at, completed_at
           FROM compiler_runs
           WHERE owner_user_id = $1
           ORDER BY created_at DESC, id DESC
           LIMIT $2`,
          [ownerUserId, fetchLimit],
        );

    const hasMore = res.rows.length > limit;
    const sliced = hasMore ? res.rows.slice(0, limit) : res.rows;
    return {
      runs: sliced.map((row) => ({
        id: row.id,
        ownerUserId: row.owner_user_id,
        policyId: row.policy_id,
        artifactId: row.artifact_id,
        policyName: row.policy_name,
        policySha256: row.policy_sha256,
        dslSource: row.dsl_source,
        ok: Boolean(row.ok),
        blockedAt: row.blocked_at,
        metricsJson: row.metrics_json,
        durationsJson: row.durations_json,
        createdAt: new Date(row.created_at).toISOString(),
        completedAt: new Date(row.completed_at).toISOString(),
      })),
      hasMore,
    };
  },

  async findCompilerRunForOwner(
    runId: string,
    ownerUserId: string,
  ): Promise<{ run: SavedCompilerRunRecord; stages: CompilerRunStageIndexItem[] } | null> {
    const db = await getCompilerDb();
    const res = await db.query<{
      id: string;
      owner_user_id: string;
      policy_id: string | null;
      artifact_id: string | null;
      policy_name: string;
      policy_sha256: string;
      dsl_source: string | null;
      ok: boolean;
      blocked_at: string | null;
      metrics_json: string;
      durations_json: string;
      created_at: string | Date;
      completed_at: string | Date;
    }>(
      `SELECT id, owner_user_id, policy_id, artifact_id, policy_name, policy_sha256, dsl_source,
              ok, blocked_at, metrics_json, durations_json, created_at, completed_at
       FROM compiler_runs
       WHERE id = $1 AND owner_user_id = $2
       LIMIT 1`,
      [runId, ownerUserId],
    );
    const row = res.rows[0];
    if (!row) {
      return null;
    }

    const stageRes = await db.query<{
      stage_name: string;
      size_bytes: number;
      created_at: string | Date;
    }>(
      `SELECT stage_name, size_bytes, created_at
       FROM compiler_run_stages
       WHERE run_id = $1
       ORDER BY stage_name ASC`,
      [runId],
    );

    return {
      run: {
        id: row.id,
        ownerUserId: row.owner_user_id,
        policyId: row.policy_id,
        artifactId: row.artifact_id,
        policyName: row.policy_name,
        policySha256: row.policy_sha256,
        dslSource: row.dsl_source,
        ok: Boolean(row.ok),
        blockedAt: row.blocked_at,
        metricsJson: row.metrics_json,
        durationsJson: row.durations_json,
        createdAt: new Date(row.created_at).toISOString(),
        completedAt: new Date(row.completed_at).toISOString(),
      },
      stages: stageRes.rows.map((s) => ({
        stageName: s.stage_name,
        sizeBytes: Number(s.size_bytes),
        createdAt: new Date(s.created_at).toISOString(),
        fetchUrl: `/compiler/api/pipeline/runs/${encodeURIComponent(runId)}/stages/${encodeURIComponent(s.stage_name)}`,
      })),
    };
  },

  async findCompilerRunStageForOwner(
    runId: string,
    ownerUserId: string,
    stageName: string,
  ): Promise<
    | { status: 'ok'; stage: SavedCompilerRunStageRecord }
    | { status: 'run_not_found' }
    | { status: 'stage_not_found' }
  > {
    const db = await getCompilerDb();
    const runCheck = await db.query<{ id: string }>(
      `SELECT id FROM compiler_runs WHERE id = $1 AND owner_user_id = $2 LIMIT 1`,
      [runId, ownerUserId],
    );
    if (!runCheck.rows[0]) {
      return { status: 'run_not_found' };
    }

    const res = await db.query<{
      run_id: string;
      stage_name: string;
      payload: unknown;
      size_bytes: number;
      created_at: string | Date;
    }>(
      `SELECT run_id, stage_name, payload, size_bytes, created_at
       FROM compiler_run_stages
       WHERE run_id = $1 AND stage_name = $2
       LIMIT 1`,
      [runId, stageName],
    );
    const row = res.rows[0];
    if (!row) {
      return { status: 'stage_not_found' };
    }

    const parsedPayload =
      typeof row.payload === 'string' ? (JSON.parse(row.payload) as unknown) : row.payload;

    return {
      status: 'ok',
      stage: {
        runId: row.run_id,
        stageName: row.stage_name,
        sizeBytes: Number(row.size_bytes),
        createdAt: new Date(row.created_at).toISOString(),
        payload: parsedPayload,
      },
    };
  },

  async saveCompilerRunStageForOwner(
    runId: string,
    ownerUserId: string,
    stage: CompilerRunStageInput,
  ): Promise<CompilerRunStageIndexItem | null> {
    const db = await getCompilerDb();
    const ownerRes = await db.query<{ id: string }>(
      `SELECT id FROM compiler_runs WHERE id = $1 AND owner_user_id = $2 LIMIT 1`,
      [runId, ownerUserId],
    );
    if (!ownerRes.rows[0]) {
      return null;
    }

    const now = new Date();
    const payloadText = JSON.stringify(stage.payload);
    const sizeBytes = Buffer.byteLength(payloadText, 'utf8');
    await db.query(
      `INSERT INTO compiler_run_stages (run_id, stage_name, payload, size_bytes, created_at)
       VALUES ($1, $2, $3::jsonb, $4, $5)
       ON CONFLICT (run_id, stage_name) DO UPDATE
       SET payload = EXCLUDED.payload,
           size_bytes = EXCLUDED.size_bytes,
           created_at = EXCLUDED.created_at`,
      [runId, stage.stageName, payloadText, sizeBytes, now],
    );

    return {
      stageName: stage.stageName,
      sizeBytes,
      createdAt: now.toISOString(),
      fetchUrl: `/compiler/api/pipeline/runs/${runId}/stages/${stage.stageName}`,
    };
  },

  async deleteCompilerRunForOwner(
    runId: string,
    ownerUserId: string,
  ): Promise<DeletedCompilerRunInfo | null> {
    const db = await getCompilerDb();
    const runRes = await db.query<{
      id: string;
      policy_id: string | null;
      artifact_id: string | null;
    }>(
      `SELECT id, policy_id, artifact_id
       FROM compiler_runs
       WHERE id = $1 AND owner_user_id = $2
       LIMIT 1`,
      [runId, ownerUserId],
    );
    const runRow = runRes.rows[0];
    if (!runRow) {
      return null;
    }

    let storageRelPath: string | null = null;
    let canDeleteArtifact = false;
    let canDeletePolicy = false;

    if (runRow.artifact_id) {
      const refRes = await db.query<{ c: string | number }>(
        `SELECT COUNT(*) AS c FROM compiler_runs WHERE artifact_id = $1 AND id <> $2`,
        [runRow.artifact_id, runId],
      );
      if (Number(refRes.rows[0]?.c ?? 0) === 0) {
        const artRes = await db.query<{ storage_rel_path: string }>(
          `SELECT storage_rel_path FROM compiler_artifacts WHERE id = $1 AND owner_user_id = $2 LIMIT 1`,
          [runRow.artifact_id, ownerUserId],
        );
        storageRelPath = artRes.rows[0]?.storage_rel_path ?? null;
        canDeleteArtifact = true;
      }
    }

    if (runRow.policy_id) {
      const polRefRes = await db.query<{ c: string | number }>(
        `SELECT COUNT(*) AS c FROM compiler_runs WHERE policy_id = $1 AND id <> $2`,
        [runRow.policy_id, runId],
      );
      if (Number(polRefRes.rows[0]?.c ?? 0) === 0) {
        canDeletePolicy = true;
      }
    }

    await db.query(`DELETE FROM compiler_run_stages WHERE run_id = $1`, [runId]);
    await db.query(`DELETE FROM compiler_runs WHERE id = $1 AND owner_user_id = $2`, [
      runId,
      ownerUserId,
    ]);

    if (canDeletePolicy && runRow.policy_id) {
      await db.query(`DELETE FROM compiler_policies WHERE id = $1 AND owner_user_id = $2`, [
        runRow.policy_id,
        ownerUserId,
      ]);
    }
    if (canDeleteArtifact && runRow.artifact_id) {
      await db.query(`DELETE FROM compiler_artifacts WHERE id = $1 AND owner_user_id = $2`, [
        runRow.artifact_id,
        ownerUserId,
      ]);
    }

    return {
      runId: runRow.id,
      policyId: runRow.policy_id,
      artifactId: runRow.artifact_id,
      storageRelPath,
      canDeleteArtifact,
      canDeletePolicy,
    };
  },
};
