import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const SAFE_UUID_SEGMENT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const DOWNLOAD_LINK_TTL_SECONDS = 120;

export function resolvePrivateStorageRoot(configuredDir?: string): string {
  const root = configuredDir
    ? path.resolve(configuredDir)
    : path.resolve(process.cwd(), '.compiler-private-storage', 'artifacts');

  // Defense-in-depth: never store generated artifacts inside a static public/ directory.
  const segments = root.split(path.sep).map((s) => s.toLowerCase());
  if (segments.includes('public')) {
    throw new Error(
      'Generated compiler artifacts must never be stored inside public/ directories.',
    );
  }

  return root;
}

export function resolveContainmentPath(rootDir: string, relativePath: string): string {
  const normalizedRoot = path.resolve(rootDir);
  const resolved = path.resolve(normalizedRoot, relativePath);
  if (resolved !== normalizedRoot && !resolved.startsWith(`${normalizedRoot}${path.sep}`)) {
    throw new Error('Artifact path escapes private storage boundary.');
  }
  return resolved;
}

export function writePrivateValidatorArtifact(input: {
  storageRoot: string;
  ownerUserId: string;
  artifactId: string;
  generatedCpp: string;
}): { storageRelPath: string; cppSizeBytes: number; sha256Hex: string } {
  if (!SAFE_UUID_SEGMENT.test(input.ownerUserId) || !SAFE_UUID_SEGMENT.test(input.artifactId)) {
    throw new Error('Invalid identifier for private artifact storage.');
  }

  const root = resolvePrivateStorageRoot(input.storageRoot);
  const storageRelPath = path.join(input.ownerUserId, `${input.artifactId}.cpp`);
  const fullPath = resolveContainmentPath(root, storageRelPath);
  fs.mkdirSync(path.dirname(fullPath), { recursive: true, mode: 0o700 });

  const buf = Buffer.from(input.generatedCpp, 'utf8');
  fs.writeFileSync(fullPath, buf, { mode: 0o600 });

  return {
    storageRelPath,
    cppSizeBytes: buf.byteLength,
    sha256Hex: crypto.createHash('sha256').update(buf).digest('hex'),
  };
}

export function readPrivateValidatorArtifact(storageRoot: string, storageRelPath: string): Buffer {
  const root = resolvePrivateStorageRoot(storageRoot);
  const fullPath = resolveContainmentPath(root, storageRelPath);
  return fs.readFileSync(fullPath);
}

export function createTimedArtifactSignature(opts: {
  artifactId: string;
  ownerUserId: string;
  expiresEpochSeconds: number;
  signingSecret: string;
}): string {
  const payload = `${opts.artifactId}:${opts.ownerUserId}:${opts.expiresEpochSeconds}`;
  return crypto.createHmac('sha256', opts.signingSecret).update(payload).digest('base64url');
}

export function verifyTimedArtifactSignature(opts: {
  artifactId: string;
  ownerUserId: string;
  expiresEpochSeconds: number;
  signature: string;
  signingSecret: string;
  nowEpochSeconds?: number;
}): boolean {
  const nowSec = opts.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(opts.expiresEpochSeconds) || opts.expiresEpochSeconds < nowSec) {
    return false;
  }
  if (opts.expiresEpochSeconds - nowSec > DOWNLOAD_LINK_TTL_SECONDS + 30) {
    return false;
  }

  const expected = createTimedArtifactSignature(opts);
  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(opts.signature, 'utf8');
  if (expectedBuf.length === 0 || expectedBuf.length !== providedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}
