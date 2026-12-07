import { NextResponse } from 'next/server';
import { checkDatabaseHealth } from '@/db';
import { validateEnv } from '@/env';
import { logSecurityEvent } from '@/lib/security/logger';

export const dynamic = 'force-dynamic';

/**
 * GET /api/health
 * Confirms server environment validation and PostgreSQL connectivity without leaking internals.
 */
export async function GET(): Promise<NextResponse> {
  const timestamp = new Date().toISOString();

  let rpId: string | null = null;
  let envStatus: 'ok' | 'invalid' = 'ok';

  try {
    const env = validateEnv();
    rpId = env.AUTH_RP_ID;
  } catch (error) {
    envStatus = 'invalid';
    logSecurityEvent('error', 'HEALTH_ENV_INVALID', {
      errorName: error instanceof Error ? error.name : 'EnvError',
    });
  }

  if (envStatus !== 'ok') {
    return NextResponse.json(
      {
        status: 'degraded',
        service: 'passkey-auth',
        checks: {
          env: 'invalid',
          database: 'skipped',
        },
        timestamp,
      },
      { status: 503, headers: { 'Cache-Control': 'no-store' } },
    );
  }

  const database = await checkDatabaseHealth();
  const healthy = database === 'connected';

  return NextResponse.json(
    {
      status: healthy ? 'ok' : 'degraded',
      service: 'passkey-auth',
      rpId,
      checks: {
        env: 'ok',
        database,
      },
      timestamp,
    },
    { status: healthy ? 200 : 503, headers: { 'Cache-Control': 'no-store' } },
  );
}
