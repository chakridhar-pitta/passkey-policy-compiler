import { NextResponse } from 'next/server';
import { checkCompilerDbHealth } from '@/db/index';
import { validateCompilerEnv } from '@/env';

export const dynamic = 'force-dynamic';

export async function GET(): Promise<NextResponse> {
  const timestamp = new Date().toISOString();
  try {
    validateCompilerEnv();
  } catch {
    return NextResponse.json(
      {
        status: 'degraded',
        service: 'compiler-workspace',
        checks: { env: 'invalid', database: 'skipped' },
        timestamp,
      },
      { status: 503, headers: { 'Cache-Control': 'no-store' } },
    );
  }

  const database = await checkCompilerDbHealth();
  const healthy = database === 'connected';
  return NextResponse.json(
    {
      status: healthy ? 'ok' : 'degraded',
      service: 'compiler-workspace',
      checks: { env: 'ok', database },
      timestamp,
    },
    { status: healthy ? 200 : 503, headers: { 'Cache-Control': 'no-store' } },
  );
}
