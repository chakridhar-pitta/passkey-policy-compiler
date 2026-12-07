import fs from 'node:fs';
import path from 'node:path';

export type TestSuiteKind = 'curated' | 'stress';

export interface RawTestCaseEntry {
  readonly id: string;
  readonly category: string;
  readonly description: string;
  readonly expected: string;
  readonly actual?: string;
  readonly status?: string;
  readonly timeMs?: number;
}

export interface PreparedTestSuiteCase {
  readonly id: string;
  readonly category: string;
  readonly description: string;
  readonly expected: string;
  readonly expectedOutcome: 'ACCEPT' | 'REJECT' | 'WARN';
  readonly candidateBuffer: Buffer;
}

function repeatToLength(seed: string, targetLen: number): Buffer {
  let out = seed;
  const pad = 'kM9#pQ2!vX4@rT7$';
  let idx = 0;
  while (out.length < targetLen) {
    out += pad[idx % pad.length];
    idx += 1;
  }
  return Buffer.from(out.slice(0, targetLen), 'utf8');
}

function unescapeTestLiteralToBuffer(raw: string): Buffer {
  const bytes: number[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1]!;
      if (next === '0') {
        bytes.push(0x00);
        i += 1;
        continue;
      }
      if (next === 'n') {
        bytes.push(0x0a);
        i += 1;
        continue;
      }
      if (next === 'r') {
        bytes.push(0x0d);
        i += 1;
        continue;
      }
      if (next === 't') {
        bytes.push(0x09);
        i += 1;
        continue;
      }
      if (next === '/' || next === '\'' || next === '"' || next === '$' || next === '\\') {
        bytes.push(next.charCodeAt(0));
        i += 1;
        continue;
      }
      if (next === 'x' && i + 3 < raw.length) {
        const hex = raw.slice(i + 2, i + 4);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          bytes.push(Number.parseInt(hex, 16));
          i += 3;
          continue;
        }
      }
      if (next === 'u' && i + 5 < raw.length) {
        const hex = raw.slice(i + 2, i + 6);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          const cp = String.fromCodePoint(Number.parseInt(hex, 16));
          for (const b of Buffer.from(cp, 'utf8')) {
            bytes.push(b);
          }
          i += 5;
          continue;
        }
      }
    }
    for (const b of Buffer.from(ch, 'utf8')) {
      bytes.push(b);
    }
  }
  return Buffer.from(bytes);
}

function synthesizeCandidateBuffer(tc: RawTestCaseEntry): Buffer {
  switch (tc.id) {
    case 'TC-PWD-031':
      return repeatToLength('K#9mXpL2!vQ4wR8zT', 64);
    case 'TC-PWD-032':
      return repeatToLength('K#9mXpL2!vQ4wR8zT', 65);
    case 'TC-PWD-033':
      return repeatToLength('K#9mXpL2!vQ4wR8zT', 72);
    case 'TC-PWD-034':
      return repeatToLength('K#9mXpL2!vQ4wR8zT', 73);
    case 'TC-PWD-035':
      return repeatToLength('K#9mXpL2!vQ4wR8zT', 128);
    case 'TC-PWD-036':
      return repeatToLength('K#9mXpL2!vQ4wR8zT', 256);
    case 'TC-PWD-037':
      return Buffer.alloc(1024, 'A');
    case 'TC-PWD-038':
      return Buffer.alloc(65536, 'A');
    case 'TC-PWD-039':
      return Buffer.from('ABabcd12!@mnpq', 'utf8');
    case 'TC-PWD-045':
      return Buffer.from(`Pass${'9'.repeat(128)}!Sec`, 'utf8');
    case 'TC-PWD-079':
    case 'TC-PWD-091':
    case 'TC-PWD-098':
    case 'TC-PWD-099':
      return Buffer.from('K9#mXpL!2026_Resilient', 'utf8');
    case 'TC-PWD-092':
    case 'TC-PWD-093':
    case 'TC-PWD-094':
    case 'TC-PWD-095':
      return Buffer.from('password123', 'utf8');
    case 'TC-PWD-084':
      return Buffer.from(`${'a'.repeat(50)}!`, 'utf8');
    default:
      break;
  }

  const parenSingle = tc.description.match(/\('([\s\S]*)'\)\s*$/);
  if (parenSingle && parenSingle[1] !== undefined) {
    return unescapeTestLiteralToBuffer(parenSingle[1]);
  }
  const parenDouble = tc.description.match(/\("([\s\S]*)"\)\s*$/);
  if (parenDouble && parenDouble[1] !== undefined) {
    return unescapeTestLiteralToBuffer(parenDouble[1]);
  }
  const singleMatch = tc.description.match(/'([^']*)'/);
  if (singleMatch && singleMatch[1] !== undefined) {
    return unescapeTestLiteralToBuffer(singleMatch[1]);
  }
  const doubleMatch = tc.description.match(/"([^"]*)"/);
  if (doubleMatch && doubleMatch[1] !== undefined) {
    return unescapeTestLiteralToBuffer(doubleMatch[1]);
  }
  return Buffer.from('K9#mXpL!2026_Resilient', 'utf8');
}

function parseExpectedOutcome(expected: string): 'ACCEPT' | 'REJECT' | 'WARN' {
  const upper = expected.trim().toUpperCase();
  if (upper.startsWith('ACCEPT')) return 'ACCEPT';
  if (upper.startsWith('WARN')) return 'WARN';
  return 'REJECT';
}

const cachedSuites = new Map<TestSuiteKind, RawTestCaseEntry[]>();

function loadSuiteEntries(suite: TestSuiteKind): RawTestCaseEntry[] {
  const existing = cachedSuites.get(suite);
  if (existing) {
    return existing;
  }
  const fileName = suite === 'stress' ? 'test_cases_100_stress.json' : 'test_cases_curated.json';
  const candidates = [
    path.resolve(process.cwd(), 'tests', 'data', fileName),
    path.resolve(process.cwd(), '..', '..', 'tests', 'data', fileName),
  ];
  const resolved = candidates.find((p) => fs.existsSync(/*turbopackIgnore: true*/ p));
  if (!resolved) {
    throw new Error(`Test suite fixture not found for "${suite}" (${fileName}).`);
  }
  const parsed = JSON.parse(
    fs.readFileSync(/*turbopackIgnore: true*/ resolved, 'utf8'),
  ) as RawTestCaseEntry[];
  cachedSuites.set(suite, parsed);
  return parsed;
}

export function getPreparedTestSuiteCases(suite: TestSuiteKind = 'curated'): PreparedTestSuiteCase[] {
  const rawList = loadSuiteEntries(suite);
  return rawList.map((tc) => ({
    id: tc.id,
    category: tc.category,
    description: tc.description,
    expected: tc.expected,
    expectedOutcome: parseExpectedOutcome(tc.expected),
    candidateBuffer: synthesizeCandidateBuffer(tc),
  }));
}
