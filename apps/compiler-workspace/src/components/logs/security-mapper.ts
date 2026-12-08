import type {
  AuditStagePayload,
  GuardStageResult,
  PipelineEvaluateResponse,
} from '@/lib/compiler/pipeline-client';

export type SecuritySeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface SecurityFindingItem {
  readonly id: string;
  readonly category: string;
  readonly severity: SecuritySeverity;
  readonly detail: string;
  readonly sourceStage: 'guard' | 'audit' | 'evaluate';
}

export interface SecurityCategoryCount {
  readonly category: string;
  readonly count: number;
}

export interface SecuritySummary {
  readonly verdictTone: 'success' | 'warning' | 'danger';
  readonly verdictStatus: string;
  readonly verdictTitle: string;
  readonly verdictDetail: string;
  readonly detectionsCount: number;
  readonly highestRiskLabel: string | null;
  readonly guardDecision: string | null;
  readonly auditDecision: string | null;
  readonly auditPassedCount: number | null;
  readonly auditTotalCount: number | null;
  readonly findings: readonly SecurityFindingItem[];
  readonly findingsByCategory: readonly SecurityCategoryCount[];
}

const RISK_ORDER: Readonly<Record<string, number>> = {
  SAFE: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function normalizeRiskSeverity(raw: string | undefined): SecuritySeverity {
  const upper = (raw ?? '').trim().toUpperCase();
  if (upper === 'CRITICAL') return 'CRITICAL';
  if (upper === 'HIGH') return 'HIGH';
  if (upper === 'MEDIUM') return 'MEDIUM';
  if (upper === 'LOW') return 'LOW';
  return 'HIGH';
}

function pickHigherRiskLabel(a: string | null, b: string | null): string | null {
  if (!a) return b;
  if (!b) return a;
  const ra = RISK_ORDER[a.toUpperCase()] ?? -1;
  const rb = RISK_ORDER[b.toUpperCase()] ?? -1;
  return rb > ra ? b : a;
}

export function buildSecuritySummary(input: {
  readonly guard: GuardStageResult | null;
  readonly audit: AuditStagePayload | null;
  readonly evaluate: PipelineEvaluateResponse | null;
}): SecuritySummary {
  const { guard, audit, evaluate } = input;
  const findings: SecurityFindingItem[] = [];

  if (guard && (guard.isAttack || guard.ok === false || guard.decision === 'BLOCK')) {
    const detailParts = [guard.attackPatternDetected, guard.explanation]
      .filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
    findings.push({
      id: 'guard-attack',
      category: guard.categoryName || 'INPUT_GUARD',
      severity: normalizeRiskSeverity(guard.riskLevel),
      detail: detailParts.join(' — ') || 'Blocked by Policy Input Guard.',
      sourceStage: 'guard',
    });
  }

  if (audit?.checklist) {
    audit.checklist.forEach((item, idx) => {
      if (!item.passed) {
        findings.push({
          id: `audit-fail-${idx}`,
          category: item.name || 'AUDIT_INVARIANT',
          severity: 'HIGH',
          detail: item.detail || 'Gate #2 static security invariant failed.',
          sourceStage: 'audit',
        });
      }
    });
  } else if (audit && (audit.gate2_passed === false || audit.ok === false || audit.decision === 'REJECT')) {
    findings.push({
      id: 'audit-reject',
      category: 'STATIC_CODE_AUDIT',
      severity: 'HIGH',
      detail: 'Generated C++ validator failed Security Gate #2.',
      sourceStage: 'audit',
    });
  }

  if (evaluate?.criticalFindings) {
    evaluate.criticalFindings.forEach((msg, idx) => {
      if (msg.trim()) {
        findings.push({
          id: `eval-crit-${idx}`,
          category: 'RUNTIME_CRITICAL',
          severity: 'HIGH',
          detail: msg,
          sourceStage: 'evaluate',
        });
      }
    });
  }

  if (evaluate?.advisoryNotes) {
    evaluate.advisoryNotes.forEach((msg, idx) => {
      if (msg.trim()) {
        findings.push({
          id: `eval-adv-${idx}`,
          category: 'RUNTIME_ADVISORY',
          severity: 'LOW',
          detail: msg,
          sourceStage: 'evaluate',
        });
      }
    });
  }

  const categoryCounts = new Map<string, number>();
  for (const f of findings) {
    categoryCounts.set(f.category, (categoryCounts.get(f.category) ?? 0) + 1);
  }
  const findingsByCategory: SecurityCategoryCount[] = Array.from(categoryCounts.entries())
    .map(([category, count]) => ({ category, count }))
    .sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));

  let highestRiskLabel: string | null =
    guard?.riskLevel && guard.riskLevel.trim() ? guard.riskLevel.trim().toUpperCase() : null;
  for (const f of findings) {
    highestRiskLabel = pickHigherRiskLabel(highestRiskLabel, f.severity);
  }

  const guardDecision = guard ? (guard.decision ?? (guard.ok === false ? 'BLOCK' : 'PASS')) : null;
  const auditDecision = audit
    ? (audit.decision ?? (audit.gate2_passed === true || audit.ok === true ? 'APPROVE' : audit.gate2_passed === false || audit.ok === false ? 'REJECT' : null))
    : null;
  const auditTotalCount = audit?.checklist ? audit.checklist.length : null;
  const auditPassedCount = audit?.checklist ? audit.checklist.filter((c) => c.passed).length : null;

  const guardBlocked = Boolean(guard && (guard.isAttack || guard.ok === false || guardDecision === 'BLOCK'));
  const auditRejected = Boolean(audit && (audit.gate2_passed === false || audit.ok === false || auditDecision === 'REJECT'));

  let verdictTone: 'success' | 'warning' | 'danger' = 'warning';
  let verdictStatus = 'PARTIAL';
  let verdictTitle = 'Partial Security Assessment';
  let verdictDetail = 'One or more security gates were not executed for this run.';

  if (guardBlocked) {
    verdictTone = 'danger';
    verdictStatus = 'BLOCK';
    verdictTitle = 'Blocked by Input Guard (Gate #1)';
    verdictDetail = guard?.explanation || guard?.categoryName || 'Adversarial policy input blocked before compilation.';
  } else if (auditRejected) {
    verdictTone = 'danger';
    verdictStatus = 'REJECT';
    verdictTitle = 'Rejected by Static Code Audit (Gate #2)';
    verdictDetail = 'Generated validator failed one or more static security invariants.';
  } else if (guard && audit && !guardBlocked && (audit.gate2_passed || auditDecision === 'APPROVE')) {
    verdictTone = 'success';
    verdictStatus = 'APPROVE';
    verdictTitle = 'Dual Security Gates Approved';
    verdictDetail = `Input Guard ${guardDecision ?? 'PASS'} · Static Audit ${auditDecision ?? 'APPROVE'}`;
  } else if (guard && !audit) {
    verdictTone = 'warning';
    verdictStatus = 'PARTIAL';
    verdictTitle = `Input Guard ${guardDecision ?? 'PASS'} · Audit Pending/Unavailable`;
    verdictDetail = 'Gate #1 passed; Gate #2 static code audit did not run for this compile.';
  } else if (!guard && !audit) {
    verdictTone = 'warning';
    verdictStatus = 'UNAVAILABLE';
    verdictTitle = 'Security Telemetry Not Provided';
    verdictDetail = 'Neither Gate #1 nor Gate #2 stage data was recorded for this run.';
  }

  return {
    verdictTone,
    verdictStatus,
    verdictTitle,
    verdictDetail,
    detectionsCount: findings.length,
    highestRiskLabel,
    guardDecision,
    auditDecision,
    auditPassedCount,
    auditTotalCount,
    findings,
    findingsByCategory,
  };
}
