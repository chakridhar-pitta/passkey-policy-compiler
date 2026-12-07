import { validateCompilerEnv } from '../env.ts';
import { purgeStaleCompilerResources } from '../lib/compiler/cleanup.ts';
import { logCompilerSecurityEvent } from '../lib/security/logger.ts';

validateCompilerEnv();
purgeStaleCompilerResources()
  .then((summary) => {
    logCompilerSecurityEvent('info', 'COMPILER_CLI_CLEANUP_DONE', { ...summary });
    process.exit(0);
  })
  .catch((error) => {
    logCompilerSecurityEvent('error', 'COMPILER_CLI_CLEANUP_FAILED', {
      errorName: error instanceof Error ? error.name : 'UnknownError',
    });
    process.exit(1);
  });
