import { WebAuthnError } from '@simplewebauthn/browser';

export type UiStateKind =
  | 'idle'
  | 'loading'
  | 'success'
  | 'empty'
  | 'unsupported'
  | 'cancelled'
  | 'timeout'
  | 'duplicate'
  | 'network_error'
  | 'server_error';

export type StatusTone = 'info' | 'loading' | 'success' | 'warning' | 'error';

export interface UiStateDescriptor {
  kind: UiStateKind;
  label: string;
  tone: StatusTone;
  title: string;
  description: string;
  isError: boolean;
}

export const PASSKEY_PRIVACY_GUARANTEE =
  'Device unlock stays on your hardware. Fingerprint, face scan, or PIN checks happen locally on your device—no biometric data is ever sent to or stored by this service.';

export const USE_A_PASSKEY_STEPS = [
  {
    title: '1. Choose "Use a passkey"',
    detail:
      'Your browser asks your device or password manager to create or select a passkey bound strictly to this website.',
  },
  {
    title: '2. Unlock locally on your device',
    detail:
      'Approve the prompt with Touch ID, Face ID, Windows Hello, or a security-key PIN. Biometric checks never leave your device.',
  },
  {
    title: '3. Cryptographic verification',
    detail:
      'Your device signs a one-time server challenge with its private key; only the public signature is sent for verification.',
  },
] as const;

export function classifyBrowserCeremonyError(error: unknown): UiStateKind {
  if (error instanceof WebAuthnError) {
    if (error.code === 'ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED') {
      return 'duplicate';
    }
    if (
      error.code === 'ERROR_AUTHENTICATOR_MISSING_DISCOVERABLE_CREDENTIAL_SUPPORT' ||
      error.code === 'ERROR_AUTHENTICATOR_MISSING_USER_VERIFICATION_SUPPORT' ||
      error.code === 'ERROR_AUTHENTICATOR_NO_SUPPORTED_PUBKEYCREDPARAMS_ALG'
    ) {
      return 'unsupported';
    }
    if (error.code === 'ERROR_CEREMONY_ABORTED') {
      const msg = `${error.message} ${error.cause instanceof Error ? error.cause.message : ''}`;
      if (/timed?\s*out/i.test(msg)) {
        return 'timeout';
      }
      return 'cancelled';
    }
    return 'server_error';
  }

  if (error instanceof TypeError) {
    return 'network_error';
  }

  return 'server_error';
}

export function extractSafeErrorMessage(payload: unknown, fallback: string): string {
  if (
    payload &&
    typeof payload === 'object' &&
    'error' in payload &&
    payload.error &&
    typeof payload.error === 'object' &&
    'message' in payload.error &&
    typeof payload.error.message === 'string' &&
    payload.error.message.trim().length > 0 &&
    payload.error.message.length <= 240
  ) {
    return payload.error.message;
  }
  return fallback;
}

export function describePasskeyUiState(
  kind: UiStateKind,
  context: 'register' | 'signin' | 'account' | 'recover',
  customDescription?: string,
  customTitle?: string,
): UiStateDescriptor {
  switch (kind) {
    case 'idle':
      return {
        kind,
        label: 'Ready',
        tone: 'info',
        title:
          customTitle ??
          (context === 'register'
            ? 'Ready to create a passkey'
            : context === 'signin'
              ? 'Ready to use a passkey'
              : context === 'recover'
                ? 'Ready for account recovery'
                : 'Account security active'),
        description:
          customDescription ??
          (context === 'account'
            ? 'Your authenticated session is verified on the server.'
            : 'Complete the prompt on your device when ready.'),
        isError: false,
      };

    case 'loading':
      return {
        kind,
        label: 'Loading',
        tone: 'loading',
        title:
          customTitle ??
          (context === 'register'
            ? 'Waiting for your device to create a passkey…'
            : context === 'signin'
              ? 'Waiting for your passkey sign-in prompt…'
              : context === 'recover'
                ? 'Verifying recovery code and passkey prompt…'
                : 'Updating account security…'),
        description:
          customDescription ??
          'Follow your browser prompt. Duplicate submissions are disabled while this ceremony is active.',
        isError: false,
      };

    case 'success':
      return {
        kind,
        label: 'Success',
        tone: 'success',
        title:
          customTitle ??
          (context === 'register'
            ? 'Passkey account created'
            : context === 'signin'
              ? 'Passkey verified — redirecting to your account…'
              : context === 'recover'
                ? 'Account recovered — redirecting to your account…'
                : 'Account security updated'),
        description:
          customDescription ??
          (context === 'register'
            ? 'Your passkey is registered and verified. Continue to Sign In to establish a server session.'
            : context === 'signin' || context === 'recover'
              ? 'Your server-side session is active.'
              : 'Your session and enrolled credentials are up to date.'),
        isError: false,
      };

    case 'empty':
      return {
        kind,
        label: 'Empty',
        tone: 'warning',
        title:
          context === 'signin'
            ? 'No matching passkey available'
            : 'No additional passkeys or recent events yet',
        description:
          customDescription ??
          'Register an account or add a backup passkey from another device so you never lose access.',
        isError: false,
      };

    case 'unsupported':
      return {
        kind,
        label: 'Unsupported device',
        tone: 'warning',
        title: 'This browser or device does not support passkeys',
        description:
          customDescription ??
          'WebAuthn passkey support is unavailable here. Use a current browser with platform passkeys enabled or connect a FIDO2 security key.',
        isError: true,
      };

    case 'cancelled':
      return {
        kind,
        label: 'Cancelled',
        tone: 'info',
        title: 'Passkey prompt was cancelled on your device',
        description:
          customDescription ??
          'You dismissed the device prompt before completing it. No changes were made, and you can retry when ready.',
        isError: true,
      };

    case 'timeout':
      return {
        kind,
        label: 'Timed out',
        tone: 'warning',
        title: 'Passkey prompt timed out before completion',
        description:
          customDescription ??
          'The passkey prompt expired before your device responded. Start a fresh prompt to try again.',
        isError: true,
      };

    case 'duplicate':
      return {
        kind,
        label: 'Already registered',
        tone: 'warning',
        title: 'This authenticator already holds a passkey for this account',
        description:
          customDescription ??
          'Choose a different device or security key, or sign in with your existing passkey.',
        isError: true,
      };

    case 'network_error':
      return {
        kind,
        label: 'Network error',
        tone: 'error',
        title: 'Could not reach the authentication service',
        description:
          customDescription ??
          'Check your network connection and try again. No passkey changes were saved.',
        isError: true,
      };

    case 'server_error':
      return {
        kind,
        label: 'Server failure',
        tone: 'error',
        title: 'Authentication service could not complete the request',
        description:
          customDescription ??
          'Your device may support passkeys, but the server rejected or could not complete this verification right now.',
        isError: true,
      };
  }
}
