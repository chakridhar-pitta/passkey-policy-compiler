import { NextResponse } from 'next/server';
import { checkDatabaseReadiness } from '@/db';
import { validateEnv } from '@/env';
import { logSecurityEvent } from '@/lib/security/logger';

export const dynamic = 'force-dynamic';

/**
 * GET /api/ready
 * Readiness probe verifying startup config AND required PostgreSQL schema tables.
 */
export async function GET(): Promise<NextResponse> {
  const timestamp = new Date().toISOString();

  try {
    validateEnv();
  } catch (error) {
    logSecurityEvent('error', 'READINESS_ENV_INVALID', {
      errorName: error instanceof Error ? error.name : 'EnvError',
    });
    return NextResponse.json(
      {
        status: 'not_ready',
        service: 'passkey-auth',
        checks: {
          env: 'invalid',
          database: 'skipped',
          schema: 'not_ready',
        },
        timestamp,
      },
      { status: 503, headers: { 'Cache-Control': 'no-store' } },
    );
  }

  const readiness = await checkDatabaseReadiness();
  const ready = readiness.database === 'connected' && readiness.schema === 'ready';

  return NextResponse.json(
    {
      status: ready ? 'ready' : 'not_ready',
      service: 'passkey-auth',
      checks: {
        env: 'ok',
        database: readiness.database,
        schema: readiness.schema,
      },
      timestamp,
    },
    { status: ready ? 200 : 503, headers: { 'Cache-Control': 'no-store' } },
  );
}
