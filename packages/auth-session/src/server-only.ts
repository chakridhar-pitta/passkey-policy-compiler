import { AuthSessionError } from './types.ts';

/**
 * Fails closed if session validation or authorization helpers are invoked in a browser environment.
 * All session verification and authorization decisions must occur strictly server-side.
 */
export function assertServerRuntime(): void {
  if (typeof globalThis !== 'undefined' && 'window' in globalThis) {
    const win = (globalThis as { window?: unknown }).window;
    if (win !== undefined) {
      throw new AuthSessionError(
        403,
        'SERVER_RUNTIME_REQUIRED',
        'Authentication session validation may only run on the server.',
      );
    }
  }
}
