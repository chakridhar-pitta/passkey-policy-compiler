/**
 * Next.js server startup hook: validates all required environment variables immediately on boot.
 */
export async function register(): Promise<void> {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    try {
      const { validateEnv } = await import('./env');
      validateEnv();
    } catch (error) {
      const { logSecurityEvent } = await import('./lib/security/logger');
      const message = error instanceof Error ? error.message : String(error);
      logSecurityEvent('error', 'STARTUP_CONFIG_INVALID', { detail: message });
      process.exit(1);
    }
  }
}
