import { validateEnv } from '../env.ts';
import { purgeExpiredSecurityRecords } from '../lib/db/cleanup.ts';
import { logSecurityEvent } from '../lib/security/logger.ts';

async function main(): Promise<void> {
  validateEnv();
  const summary = await purgeExpiredSecurityRecords();
  console.log('[db:cleanup] Expired security record cleanup complete:', JSON.stringify(summary));
}

main()
  .then(() => {
    process.exit(0);
  })
  .catch((error) => {
    logSecurityEvent('error', 'DB_CLEANUP_FAILED', {
      errorName: error instanceof Error ? error.name : 'UnknownError',
    });
    process.exit(1);
  });
