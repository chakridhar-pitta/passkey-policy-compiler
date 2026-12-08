import type {
  TestSuiteCaseItem,
  TestSuiteKind,
  TestSuiteStagePayload,
} from '@/lib/compiler/pipeline-client';

export interface TestResultsCategoryStat {
  readonly category: string;
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly passRate: number;
}

export interface TestResultsChartData {
  readonly suite: TestSuiteKind;
  readonly isStress: boolean;
  readonly honestSuiteLabel: string;
  readonly totalCases: number;
  readonly matchedCount: number;
  readonly mismatchCount: number;
  readonly passRate: number;
  readonly passPct: number;
  readonly failPct: number;
  readonly acceptedCount: number;
  readonly rejectedCount: number;
  readonly durationMs: number;
  readonly categories: readonly TestResultsCategoryStat[];
}

function maskLiteralToken(literal: string): string {
  if (literal.length === 0) {
    return '(empty string)';
  }
  const chars = Array.from(literal);
  if (chars.length <= 2) {
    return `${'•'.repeat(chars.length)} (${chars.length})`;
  }
  if (chars.length <= 6) {
    return `${chars[0]}${'•'.repeat(chars.length - 1)} (${chars.length})`;
  }
  const head = chars.slice(0, 2).join('');
  const tail = chars[chars.length - 1] ?? '';
  return `${head}${'•'.repeat(Math.min(8, chars.length - 3))}${tail} (${chars.length})`;
}

/**
 * Extracts a safe display input label from real test case metadata without exposing raw secrets.
 */
export function extractMaskedCaseInput(tc: TestSuiteCaseItem): string {
  const description = tc.description?.trim() ?? '';
  if (!description) {
    return 'Not provided by engine';
  }

  const parenSingle = description.match(/\('([\s\S]*)'\)\s*$/);
  if (parenSingle && parenSingle[1] !== undefined) {
    return maskLiteralToken(parenSingle[1]);
  }
  const parenDouble = description.match(/\("([\s\S]*)"\)\s*$/);
  if (parenDouble && parenDouble[1] !== undefined) {
    return maskLiteralToken(parenDouble[1]);
  }
  const inlineSingle = description.match(/'([^']*)'/);
  if (inlineSingle && inlineSingle[1] !== undefined) {
    return maskLiteralToken(inlineSingle[1]);
  }
  const inlineDouble = description.match(/"([^"]*)"/);
  if (inlineDouble && inlineDouble[1] !== undefined) {
    return maskLiteralToken(inlineDouble[1]);
  }
  return description;
}

/**
 * Masks any quoted sample password tokens inside a test case description.
 */
export function maskCaseDescription(description: string | undefined): string {
  const trimmed = description?.trim() ?? '';
  if (!trimmed) {
    return '';
  }
  return trimmed
    .replace(/\('([\s\S]*)'\)\s*$/, (_m, inner: string) => `(${maskLiteralToken(inner)})`)
    .replace(/\("([\s\S]*)"\)\s*$/, (_m, inner: string) => `(${maskLiteralToken(inner)})`)
    .replace(/'([^']*)'/g, (_m, inner: string) => `'${maskLiteralToken(inner)}'`)
    .replace(/"([^"]*)"/g, (_m, inner: string) => `"${maskLiteralToken(inner)}"`);
}

export function buildTestResultsChartData(
  payload: TestSuiteStagePayload | null,
  selectedSuite: TestSuiteKind,
): TestResultsChartData | null {
  if (!payload) {
    return null;
  }

  const resolvedSuite: TestSuiteKind =
    payload.suite ?? (payload.suiteLabel?.toLowerCase().includes('stress') ? 'stress' : selectedSuite);
  const isStress =
    resolvedSuite === 'stress' || Boolean(payload.suiteLabel?.toLowerCase().includes('stress'));
  const honestSuiteLabel = isStress ? 'Stress / known gaps' : 'Curated';

  const totalCases = Math.max(0, payload.totalCases);
  const matchedCount = Math.max(0, Math.min(totalCases, payload.matchedCount));
  const mismatchCount = Math.max(0, payload.mismatchCount);
  const denom = totalCases > 0 ? totalCases : matchedCount + mismatchCount;
  const passPct = denom > 0 ? Math.round((matchedCount / denom) * 100) : 0;
  const failPct = denom > 0 ? Math.max(0, 100 - passPct) : 0;

  const bucketMap = new Map<string, { passed: number; failed: number }>();
  for (const tc of payload.cases) {
    const category = tc.category?.trim();
    if (!category) {
      continue;
    }
    const bucket = bucketMap.get(category) ?? { passed: 0, failed: 0 };
    if (tc.matched) {
      bucket.passed += 1;
    } else {
      bucket.failed += 1;
    }
    bucketMap.set(category, bucket);
  }

  const categories: TestResultsCategoryStat[] = Array.from(bucketMap.entries()).map(
    ([category, counts]) => {
      const total = counts.passed + counts.failed;
      const catPassRate = total > 0 ? Math.round((counts.passed / total) * 100) : 0;
      return {
        category,
        total,
        passed: counts.passed,
        failed: counts.failed,
        passRate: catPassRate,
      };
    },
  );

  return {
    suite: resolvedSuite,
    isStress,
    honestSuiteLabel,
    totalCases,
    matchedCount,
    mismatchCount,
    passRate: payload.passRate,
    passPct,
    failPct,
    acceptedCount: payload.acceptedCount,
    rejectedCount: payload.rejectedCount,
    durationMs: payload.durationMs,
    categories,
  };
}
