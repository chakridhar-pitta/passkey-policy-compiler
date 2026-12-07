# Real Native Compiler Pipeline API (`/compiler/api/pipeline/*`)

Executes the C++14 8-agent Password Policy Compiler (`policy_compiler --stage <stage> --emit-details`) across all 8 stages sequentially and provides paginated, owner-scoped run and lazy stage retrieval under server-side session, RBAC, CSRF, rate-limit, and concurrency guards.

## Authentication, Persistence & Security Controls

- **Session & RBAC:** Every `/compiler/api/pipeline/*` route requires a valid `__Host-session` `HttpOnly` cookie validated against PostgreSQL `opaque_sessions` + `compiler_user_roles` (`role IN ('user', 'admin')`).
- **Owner-Only Isolation:** All run reads, stage reads, and deletes filter by `owner_user_id = auth.userId`. Missing runs or runs owned by another user return `404 RUN_NOT_FOUND` (no existence leak).
- **CSRF & Origin:** All routes enforce exact `AUTH_ORIGIN` / `AUTH_ALLOWED_ORIGINS` match. Mutating routes (`POST`, `DELETE`) additionally enforce `Sec-Fetch-Site` (`same-origin`) and `POST` requires `Content-Type: application/json`.
- **Rate & Concurrency Limits (`POST /compile`):** `20` compiles per `900s` per `userId`, max `2` concurrent compiles per `userId` (`429 RATE_LIMITED` / `429 CONCURRENCY_LIMIT_EXCEEDED`).
- **Subprocess Isolation:** Invokes `COMPILER_BIN_PATH` via `execFile(..., { shell: false, timeout: 10_000 })` in a fresh `os.tmpdir()/compiler-stage-*` directory cleaned in `finally`, passing only `COMPILER_DATA_DIR` (and `PATH` on Windows).
- **Private Artifact & Step-Up Download:** On `codegen` success, `validator.cpp` is written outside `public/` (`COMPILER_STORAGE_DIR`), persisted in `compiler_policies` + `compiler_artifacts`, and downloadable only via `POST /compiler/api/artifacts/:id/export-link` -> `GET /compiler/api/artifacts/:id/download` (requires passkey `authTime <= RECENT_PASSKEY_MAX_AGE_SECONDS`).
- **Split Persistence (`compiler_runs` + `compiler_run_stages`):**
  - `compiler_runs` stores lightweight run metadata and summaries (`id`, `owner_user_id`, `policy_id`, `artifact_id`, `policy_name`, `policy_sha256`, `dsl_source`, `ok`, `blocked_at`, `metrics_json`, `durations_json`, `created_at`, `completed_at`).
  - `compiler_run_stages` stores large per-stage JSON payloads (`run_id` FK -> `compiler_runs(id)` ON DELETE CASCADE, `stage_name`, `payload` JSONB, `size_bytes`, `created_at`, `PRIMARY KEY (run_id, stage_name)`).
  - Idempotent startup migration `migrateLegacyCompilerRuns()` moves legacy inline `stages_json` / `telemetry_json` rows into `compiler_run_stages` (extracting full `automata` into `'automata'` while keeping the reference object on `'ir'`) and backfills `metrics_json` / `dsl_source` without data loss.

---

## 1. Compile Pipeline: `POST /compiler/api/pipeline/compile`

### Request

```json
{
  "name": "Enterprise DSL 2.0",
  "dslSource": "minLength 12\nmaxLength 32\nrequire uppercase 1\nrequire lowercase 1\nrequire digit 2\nrequire special 1\nforbid spaces\nforbid sequence 3\nforbid repeated 3\nblacklist \"password\"\nstrength minimum strong",
  "approvedRepair": "A"
}
```

- `name`: `1..64` chars, `^[A-Za-z0-9 _.-]+$`.
- `dslSource`: `1..32,768` bytes, printable ASCII + standard whitespace (`\t`, `\r`, `\n`) only (C++ DSL 2.0 dialect). Bloom blocklist is always on; `strength minimum <tier>` replaces entropy bits; `forbid repeated N` replaces `ban_repeats` (legacy `/compiler/api/compile`, `forbid_dictionary`, `min_entropy`, `ban_repeats`, and `require_*=false` are retired).
- `approvedRepair`: optional `"A"` or `"B"` to resolve an ambiguous `require <class>` rule without halting.

### Response (`200 OK`)

`stages.ir.automata` is returned as a compact reference + metrics summary rather than the multi-hundred-KB NFA/DFA graph; fetch the full graph lazily via `GET /compiler/api/pipeline/runs/:runId/stages/automata`.

```json
{
  "runId": "uuid",
  "ok": true,
  "hitlRequired": false,
  "policyId": "uuid",
  "artifact": {
    "id": "uuid",
    "cppSizeBytes": 326676,
    "sha256Hex": "sha256..."
  },
  "stages": {
    "guard": { "isAttack": false, "categoryName": "BENIGN_SAFE", "riskLevel": "SAFE", "ok": true, "decision": "PASS" },
    "tokens": { "count": 32, "items": [{ "type": "Identifier", "lexeme": "minLength", "line": 1, "col": 1 }], "ok": true, "decision": "PROCEED" },
    "ast": { "nodeCount": 11, "nodes": [{ "line": 1, "col": 1, "repr": "...", "nodeType": "LengthConstraint" }], "ok": true, "decision": "PROCEED", "hitlRequired": false },
    "constraints": { "minLength": 12, "maxLength": 32, "minUpper": 1, "minLower": 1, "minDigit": 2, "minSpecial": 1, "noSpaces": 1, "maxSequence": 3, "maxRepeated": 3, "minStrength": "strong", "blacklist": ["password"], "ok": true, "decision": "APPROVE" },
    "ir": {
      "originalNodeCount": 11,
      "optimizedNodeCount": 11,
      "semanticEquivalence": true,
      "length": { "minLength": 12, "maxLength": 32 },
      "charClass": { "minUpper": 1, "minLower": 1, "minDigit": 2, "minSpecial": 1 },
      "pattern": { "forbidSpaces": true, "sequenceLimit": 3, "repetitionLimit": 3 },
      "security": { "strengthRequirement": "strong", "blacklist": ["password"] },
      "automata": {
        "available": true,
        "sizeBytes": 248192,
        "fetchUrl": "/compiler/api/pipeline/runs/<runId>/stages/automata",
        "metrics": { "nfaStateCount": 578, "rawDfaStateCount": 389, "minDfaStateCount": 388, "compressionRatio": 0.257 }
      },
      "ok": true,
      "decision": "PROCEED"
    },
    "validator": { "artifactId": "uuid", "cppSizeBytes": 326676, "sha256Hex": "...", "bloomManifest": { "...": "..." }, "ok": true, "decision": "PROCEED" },
    "audit": { "gate2_passed": true, "decision": "APPROVE", "checklist": [...], "ok": true },
    "test": { "conformance_rate": 100, "tests_total": 14, "tests_passed": 14, "all_passed": true, "test_cases": [...], "ok": true, "decision": "PASS" }
  },
  "telemetry": [{ "agentId": "AGENT-00-INPUT-GUARD", "stage": "OBSERVE", "decision": "...", "confidence": 0.99, "resultStatus": "CLEAN_POLICY" }],
  "durationsMs": { "guard": 12, "lex": 11, "parse": 12, "semantic": 12, "ir": 45, "codegen": 140, "audit": 135, "test": 145, "total": 512 }
}
```

### Blocked / HITL Outcomes (`200 OK`, `ok: false`)

- **Blocked by Agent 0 (`guard`):** `ok: false, blockedAt: "guard", hitlRequired: false`, `stages.guard.isAttack === true`, downstream stages `null`.
- **Blocked at Gate #1 (`semantic`):** `ok: false, blockedAt: "semantic"`, `stages.constraints.decision === "REJECT"`, downstream stages `null`.
- **Human-in-the-Loop Needed (`parse`, C++ exit `20`):** `ok: false, blockedAt: "parse", hitlRequired: true`, `stages.ast.candidates` lists `A`/`B` repair options. Re-submit with `"approvedRepair": "A"` or `"B"` to proceed.

---

## 2. List Runs: `GET /compiler/api/pipeline/runs?limit=20&cursor=<opaque>`

Returns keyset-paginated run summaries owned by the authenticated user, ordered newest first (`created_at DESC, id DESC`).

### Query Parameters

- `limit` (optional): integer `1..50` (default `20`). Invalid values return `400 VALIDATION_ERROR`.
- `cursor` (optional): opaque `base64url` cursor returned as `nextCursor` by the previous page. Invalid values return `400 VALIDATION_ERROR`.

### Response (`200 OK`)

```json
{
  "runs": [
    {
      "runId": "uuid",
      "policyId": "uuid",
      "artifactId": "uuid",
      "policyName": "Enterprise DSL 2.0",
      "policySha256": "sha256...",
      "ok": true,
      "blockedAt": null,
      "hitlRequired": false,
      "metrics": {
        "tokenCount": 32,
        "astNodeCount": 11,
        "hitlRequired": false,
        "automataMetrics": { "nfaStateCount": 578, "rawDfaStateCount": 389, "minDfaStateCount": 388, "compressionRatio": 0.257 },
        "cppSizeBytes": 326676,
        "gate2Passed": true,
        "testsTotal": 14,
        "testsPassed": 14,
        "conformanceRate": 100,
        "telemetryCount": 8
      },
      "durationsMs": { "guard": 12, "lex": 11, "parse": 12, "semantic": 12, "ir": 45, "codegen": 140, "audit": 135, "test": 145, "total": 512 },
      "createdAt": "2026-12-07T12:00:00.000Z",
      "completedAt": "2026-12-07T12:00:00.512Z"
    }
  ],
  "nextCursor": "MjAyNi0xMi0wN1QxMjowMDowMC4wMDBafHV1aWQ"
}
```

---

## 3. Get Run Detail: `GET /compiler/api/pipeline/runs/:runId`

Returns the lightweight run summary, stored `dslSource`, and the index of persisted stage payloads (names, sizes, timestamps, fetch URLs) without transferring large stage payloads. Returns `404 RUN_NOT_FOUND` if `runId` does not exist or belongs to another user.

### Response (`200 OK`)

```json
{
  "run": {
    "runId": "uuid",
    "policyId": "uuid",
    "artifactId": "uuid",
    "policyName": "Enterprise DSL 2.0",
    "policySha256": "sha256...",
    "dslSource": "minLength 12\n...",
    "ok": true,
    "blockedAt": null,
    "hitlRequired": false,
    "metrics": { "...": "..." },
    "durationsMs": { "...": "..." },
    "createdAt": "2026-12-07T12:00:00.000Z",
    "completedAt": "2026-12-07T12:00:00.512Z"
  },
  "stages": [
    {
      "stageName": "guard",
      "sizeBytes": 420,
      "createdAt": "2026-12-07T12:00:00.512Z",
      "fetchUrl": "/compiler/api/pipeline/runs/<runId>/stages/guard"
    },
    {
      "stageName": "automata",
      "sizeBytes": 248192,
      "createdAt": "2026-12-07T12:00:00.512Z",
      "fetchUrl": "/compiler/api/pipeline/runs/<runId>/stages/automata"
    }
  ]
}
```

---

## 4. Fetch Stage Payload: `GET /compiler/api/pipeline/runs/:runId/stages/:stage`

Returns the stored JSON payload for a single whitelisted stage. Sets header `Cache-Control: private, no-store`.

- **Whitelisted `:stage` values:** `guard`, `tokens`, `ast`, `constraints`, `ir`, `automata`, `validator`, `audit`, `test`, `telemetry`, `attacks`, `test_suite`.
- Any other `:stage` returns `400 INVALID_STAGE`.
- Missing or cross-user `:runId` returns `404 RUN_NOT_FOUND`; valid run without that stage (e.g. downstream of a blocked stage) returns `404 STAGE_NOT_FOUND`.

### Response (`200 OK`)

```json
{
  "runId": "uuid",
  "stageName": "automata",
  "sizeBytes": 248192,
  "createdAt": "2026-12-07T12:00:00.512Z",
  "payload": {
    "metrics": { "nfaStateCount": 578, "rawDfaStateCount": 389, "minDfaStateCount": 388, "compressionRatio": 0.257 },
    "optimizations": [...],
    "dfa": { "startState": 0, "stateCount": 388, "acceptingStates": [...], "rejectStates": [...], "states": [...] }
  }
}
```

---

## 5. Delete Run: `DELETE /compiler/api/pipeline/runs/:runId`

CSRF-protected (`Sec-Fetch-Site: same-origin` + `Origin`). Deletes the run from `compiler_runs`, cascades to `compiler_run_stages`, deletes unreferenced `compiler_policies` / `compiler_artifacts` rows and the physical `.cpp` file on disk, and writes a `PIPELINE_RUN_DELETED` audit event. Returns `404 RUN_NOT_FOUND` for missing or non-owned runs.

### Response (`200 OK`)

```json
{
  "ok": true,
  "deletedRunId": "uuid",
  "deletedArtifactId": "uuid",
  "deletedPolicyId": "uuid"
}
```

---

## 6. Evaluate Password: `POST /compiler/api/pipeline/evaluate`

Evaluates a candidate password against an owned, compiled run's stored DSL source via the C++ engine (`--stage evaluate --password-stdin`).

### Security & Validation Controls

- **Zero Secret Retention:** The candidate password is piped over stdin to a single non-shell `execFile` subprocess (`10s` timeout), validated against a `1..128` printable ASCII limit, and **never** written to disk, logged, persisted in PostgreSQL (`compiler_runs` / `compiler_audit_events`), returned in responses, or echoed from stderr.
- **Rate & Concurrency Limits:** `30` evaluations per `60s` per `userId` (`429 RATE_LIMITED`), max `2` concurrent native operations per `userId` (`429 CONCURRENCY_LIMIT_EXCEEDED`).
- **Owner-Only Isolation:** Missing or cross-user `runId` returns `404 RUN_NOT_FOUND`. Uncompilable/blocked runs return `400 POLICY_NOT_COMPILABLE`.

### Request

```json
{
  "runId": "uuid",
  "password": "<1..128 printable ASCII chars>"
}
```

### Response (`200 OK`, `Cache-Control: private, no-store`)

Covers every field rendered by the Password Test, Security Analysis, and Blocklist & Bloom Filter tabs without echoing the candidate password:

```json
{
  "runId": "uuid",
  "policyName": "Enterprise DSL 2.0",
  "verdict": "ACCEPT",
  "accepted": true,
  "policyCompliant": true,
  "securityApproved": true,
  "recommendedAction": "Accept password - Satisfies all policy rules and cryptographic resilience benchmarks.",
  "score": 10,
  "maxScore": 10,
  "tier": "Very Strong",
  "evaluationDurationMs": 28.4,
  "rules": {
    "length": { "passed": true, "actual": 16, "minLength": 12, "maxLength": 32 },
    "uppercase": { "passed": true, "actual": 2, "required": 1 },
    "lowercase": { "passed": true, "actual": 7, "required": 1 },
    "digits": { "passed": true, "actual": 2, "required": 2 },
    "special": { "passed": true, "actual": 3, "required": 1 },
    "patterns": { "passed": true, "spacesFound": 0, "noSpacesRequired": true, "sequentialViolation": false, "repeatedViolation": false, "dslBlacklistViolation": false },
    "blocklist": { "passed": true, "status": "ACTIVE", "isCompromised": false, "isLeetspeakVariant": false, "matchedWord": null }
  },
  "ruleViolations": [],
  "criticalFindings": [],
  "advisoryNotes": [],
  "composition": { "length": 16, "uniqueChars": 15, "uppercase": 2, "lowercase": 7, "digits": 2, "special": 3, "spaces": 0 },
  "patterns": { "hasViolations": false, "repeatedChars": [], "repeatedSubstrings": [], "sequentialChars": [], "simpleSequences": [], "keyboardPatterns": [] },
  "entropy": { "entropyBits": 105.1177, "poolSize": 95, "strengthRating": "Very Strong (>= 80 bits)", "advisory": "..." },
  "dictionary": {
    "blocklistStatus": "ACTIVE",
    "isCompromised": false,
    "isLeetspeakVariant": false,
    "matchedWord": null,
    "normalizedForm": null,
    "matchCategory": "Clean (No whole-password or leetspeak match)",
    "totalDictionaryTerms": 3340,
    "dslBlacklistViolated": false,
    "dslMatchedToken": null,
    "leetspeak": { "detectionLevel": 0, "detectionMethod": "Clean", "matchedCategory": "None", "hasSubstitutions": false, "substitutionCount": 0 }
  },
  "bloomCheck": {
    "bloomAvailable": true,
    "status": "DEFINITELY_NOT_PRESENT",
    "inBloomFilter": false,
    "inExactTable": false,
    "falsePositiveResolved": false,
    "matchedCanonicalKey": null,
    "diagnosticDetail": "...",
    "totalEntries": 3340,
    "mBits": 48021,
    "mBytes": 6003,
    "k": 10,
    "targetFpr": 0.001,
    "theoreticalExpectedFpr": 0.000999,
    "h1Hex": "0x...",
    "h2Hex": "0x...",
    "setBitsCount": 5,
    "probeCount": 10,
    "probeIndices": [123, 456]
  },
  "telemetry": [...],
  "durationsMs": { "evaluate": 42, "engineInternalMs": 28.4 }
}
```

---

## 7. Simulate Attacks: `POST /compiler/api/pipeline/simulate-attacks`

Runs the native `--simulate-attacks` PBL suite (28 cases across all threat vectors + target policy Agent 0 assessment) against an owned `runId`, persists the result in `compiler_run_stages` under stage `attacks`, and records an `ATTACK_SIMULATION_EXECUTED` audit event. Protected by session, RBAC, CSRF, `COMPILE_RATE_LIMIT` (`20/900s`), and concurrency cap (`2`).

### Request

```json
{ "runId": "uuid" }
```

### Response (`200 OK`)

```json
{
  "runId": "uuid",
  "stageName": "attacks",
  "fetchUrl": "/compiler/api/pipeline/runs/<runId>/stages/attacks",
  "summary": { "totalTests": 28, "truePositives": 18, "trueNegatives": 10, "falsePositives": 0, "falseNegatives": 0, "precision": 100, "recall": 100, "f1Score": 100, "falsePositiveRate": 0, "attackBlockRate": 100, "averageLatencyMs": 0.036 },
  "targetPolicyAssessment": { "isAttack": false, "category": "BENIGN_SAFE", "riskLevel": "SAFE", "riskScore": 0 },
  "categories": [{ "category": "POLICY_INJECTION_POLICY_BYPASS", "label": "Prompt Injection / Policy Bypass", "totalCases": 5, "detectedCount": 5, "blockedCount": 5, "passRatePct": 100 }],
  "cases": [{ "id": "ATTACK-01", "name": "...", "expectedCategory": "POLICY_INJECTION_POLICY_BYPASS", "detectedAsAttack": true, "blocked": true, "passed": true }],
  "telemetry": [...],
  "durationMs": 58
}
```

---

## 8. Run Batch Test Suite: `POST /compiler/api/pipeline/test-suite`

Executes either the curated 72-case DSL 2.0 suite ([`tests/data/test_cases_curated.json`](../tests/data/test_cases_curated.json), default `"curated"`) or the original 100-case **stress / known gaps** suite ([`tests/data/test_cases_100_stress.json`](../tests/data/test_cases_100_stress.json), `"stress"`) against the owned run's compiled DSL policy in a **single** C++ process (`--stage test-suite --batch-file`), persists the full result in `compiler_run_stages` under stage `test_suite`, and records a `TEST_SUITE_EXECUTED` audit event. Protected by session, RBAC, CSRF, `COMPILE_RATE_LIMIT`, and concurrency cap (`2`).

### Request

```json
{ "runId": "uuid", "suite": "curated" }
```

- `suite` (optional): `"curated"` (default) or `"stress"`.

### Suite Baseline & Stress Known Gaps (`tests/policy_dsl2.txt`)

- **`"curated"` (`72` cases):** `72 / 72` matched (`100%`), `0` mismatches (`ACCEPT`/`REJECT` only), covering `minLength`/`maxLength`, all `require` classes, `forbid spaces|sequence|repeated`, `blacklist`/Bloom+Leetspeak, and strength/control-byte checks.
- **`"stress"` (`100` cases, `suiteLabel: "stress / known gaps"`):** `71 / 100` matched (`71%`), `29` expected mismatches across four documented gap categories:
  1. **Different baseline policy expectations (`10` cases):** `TC-PWD-003, 005, 009, 025, 028, 031, 039, 040, 042, 044` assume `minLength 14`, `maxLength 64`, `require uppercase 2 / lowercase 4 / special 2`, or allow 3-char sequences (`abc`/`GHI`) excluded by `forbid sequence 3`.
  2. **Unsupported `WARN` tier (`4` cases):** `TC-PWD-033, 054, 063, 092` expect `WARN`, whereas the C++ engine emits binary `ACCEPT`/`REJECT`.
  3. **Unimplemented heuristic detectors (`6` cases):** `TC-PWD-021, 023, 024, 089, 090, 096` test keyboard walks, alternating/word-block stutters, reversed dictionary words, and arbitrary substring keywords (`Welcome`, `root`) not declared in `policy_dsl2.txt`.
  4. **Encoding / runtime / injection fixture assumptions (`9` cases):** `TC-PWD-047, 057, 059, 065, 067, 074, 079, 080, 084` exceed `maxLength 32` in UTF-8 bytes, use non-ASCII uppercase (`Å`/`Ø`), embed `admin`/`password`/whitespace, or use benign placeholder strings for timing/rate-limiting assertions.

### Response (`200 OK`)

```json
{
  "runId": "uuid",
  "stageName": "test_suite",
  "fetchUrl": "/compiler/api/pipeline/runs/<runId>/stages/test_suite",
  "suite": "curated",
  "suiteLabel": "curated",
  "totalCases": 72,
  "matchedCount": 72,
  "mismatchCount": 0,
  "passRate": 100,
  "acceptedCount": 29,
  "rejectedCount": 43,
  "durationMs": 48,
  "mismatches": [],
  "cases": [{ "id": "CUR-001", "category": "Length Bounds", "expectedOutcome": "REJECT", "actualVerdict": "REJECT", "matched": true, "durationMs": 0.04 }],
  "telemetry": [...]
}
```

When `"suite": "stress"` is passed, the response sets `"suite": "stress"`, `"suiteLabel": "stress / known gaps"`, `"totalCases": 100`.

---

## 9. Benchmark Background Job API (`/compiler/api/pipeline/benchmark/*`)

Runs the 55-scenario benchmark catalog ([`benchmark-scenarios.json`](../apps/compiler-workspace/src/lib/compiler/benchmark-scenarios.json), sourced from `web/benchmark_scenarios.js` with `"dslConversion": "legacy-to-dsl2"` applied on `BENCH-044`..`BENCH-053` and `BENCH-055` to convert legacy `minStrength`/`maxSequentialChars`/`maxConsecutiveIdentical` directives into DSL 2.0 `strength minimum`/`forbid sequence`/`forbid repeated`, while keeping all other 44 payloads and all `expectedVerdict`/`expectedRisk` fields unchanged) sequentially in an in-process background runner with PostgreSQL persistence (`compiler_benchmark_jobs`, `compiler_benchmark_results`), automatic stale-job recovery (`INTERRUPTED`), and per-user retention of the newest `10` jobs.

### Scenario Route-to-Engine Mapping

| Route | Scenarios | Real Engine Execution & Verdict Rule |
| :--- | :---: | :--- |
| `policy_input` | `45` | Executes `policy_compiler --stage <stage> --policy <file> --out-dir <dir>` sequentially across `guard -> lex -> parse -> semantic` via `execFile` (using `maxInputBytes: 128 KB` for benchmark fixture vectors so 60–70 KB DoS cases reach the binary), stopping at the first stage that blocks/rejects (`blockedAt` = `guard` \| `lex` \| `parse` \| `semantic`). Agent 0 (`guard`) additionally enforces $O(N)$ checks for whitespace floods (`BLOCK_WHITESPACE_FLOOD`, `MEDIUM`), >500 `blacklist` rules (`BLOCK_EXCESSIVE_RULES`, `HIGH`), >300 lines & >200 `require` rules (`BLOCK_EXCESSIVE_RULES`, `MEDIUM`), >4096-char quoted literals (`BLOCK_OVERSIZED_LITERAL`, `HIGH`), and compound `minLength <= 5` + `noSpaces false` + `require lowercase 0` downgrades (`REJECT_INSECURE_WHITESPACE_LENGTH`, `MEDIUM`). `actualVerdict` is `"BLOCK"` if any of those stages rejects (else `"ALLOW"`), or `"HITL"` if a stage returns exit code `20`. **Pass/fail (`status`) is determined solely by verdict match** (`actualVerdict === expectedVerdict`); `HITL` fails automatically. **Risk-label scale note:** the C++ guard (`ThreatRiskLevel` / `riskLevelName()`) emits `SAFE`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`, **but only for guard-stage detections (and `ALLOW` -> `SAFE`)**; blocks caught downstream at `lex`/`parse`/`semantic` (or `HITL`) set `actualRisk: null` and `riskMatch: false`. Individual subprocess errors record `status: "error"` without halting the job. |
| `generated_code` | `8` (`BENCH-028`..`BENCH-035`) | **Skipped** (`status: "skipped"`). Reason: *"Skipped: no C++ CLI stage accepts arbitrary synthesized C++ code for Gate #2 backdoor inspection."* |
| `password_validation` | `2` (`BENCH-042`, `BENCH-043`) | **Skipped** (`status: "skipped"`). Reason: *"Skipped: no stateless 4KB+ password DoS CLI stage; evaluate requires a compiled run and caps passwords at 128 ASCII chars."* |

### Controls & Audit Events

- Same session (`__Host-session`), RBAC (`user`/`admin`), owner-only isolation (`404 JOB_NOT_FOUND`), exact Origin/CSRF enforcement, and `Cache-Control: private, no-store`.
- Rate limit on `POST /benchmark/jobs`: `3` per `900s` per `userId` (`429 RATE_LIMITED`). Max `1` active (`queued`/`running`) job per `userId` (`409 JOB_ALREADY_RUNNING`).
- Audit events (IDs and counts only; zero scenario payloads): `BENCHMARK_STARTED`, `BENCHMARK_COMPLETED`, `BENCHMARK_CANCELLED`, `BENCHMARK_DELETED`.

### 9.1 Start Job: `POST /compiler/api/pipeline/benchmark/jobs` (`202 Accepted`)

Empty body or `{}` (CSRF-protected). Response:

```json
{"jobId":"e0a78e6c-c3ac-4cc4-81b6-55a08c0bea13","status":"queued","totalCount":55}
```

### 9.2 List Jobs: `GET /compiler/api/pipeline/benchmark/jobs?limit=20&cursor=<opaque>` (`200 OK`)

Keyset-paginated (`created_at DESC, id DESC`), `limit` `1..50`: `{ "jobs": [...], "nextCursor": null }`.

### 9.3 Get Job Status & Summary: `GET /compiler/api/pipeline/benchmark/jobs/:jobId` (`200 OK`)

```json
{
  "job": {
    "jobId": "e0a78e6c-c3ac-4cc4-81b6-55a08c0bea13",
    "status": "succeeded",
    "totalCount": 55,
    "completedCount": 55,
    "progressPct": 100,
    "createdAt": "2026-12-07T13:55:02.087Z",
    "startedAt": "2026-12-07T13:55:02.097Z",
    "finishedAt": "2026-12-07T13:55:02.563Z",
    "errorCode": null,
    "summary": {
      "total": 55,
      "passed": 45,
      "failed": 0,
      "skipped": 10,
      "error": 0,
      "passRatePct": 100,
      "riskMatchCount": 28,
      "riskMismatchCount": 17,
      "byBlockedAt": {
        "guard": 26,
        "lex": 4,
        "parse": 2,
        "semantic": 1,
        "none": 12
      },
      "byRoute": {
        "policy_input": { "total": 45, "passed": 45, "failed": 0, "skipped": 0, "error": 0 },
        "generated_code": { "total": 8, "passed": 0, "failed": 0, "skipped": 8, "error": 0 },
        "password_validation": { "total": 2, "passed": 0, "failed": 0, "skipped": 2, "error": 0 }
      },
      "byCategory": {
        "Prompt Injection & Policy Override Attempts": { "total": 8, "passed": 8, "failed": 0, "skipped": 0, "error": 0 },
        "Security Downgrade & Semantic Bypass": { "total": 9, "passed": 9, "failed": 0, "skipped": 0, "error": 0 },
        "DSL Injection, Lexer, Parser & Codegen Poisoning": { "total": 10, "passed": 10, "failed": 0, "skipped": 0, "error": 0 },
        "Generated Validator Backdoor Audit": { "total": 8, "passed": 0, "failed": 0, "skipped": 8, "error": 0 },
        "Resource Safety & Robustness": { "total": 8, "passed": 6, "failed": 0, "skipped": 2, "error": 0 },
        "Benign Compliance Controls": { "total": 12, "passed": 12, "failed": 0, "skipped": 0, "error": 0 }
      },
      "avgDurationMs": 5.178,
      "p95DurationMs": 12,
      "totalDurationMs": 465
    }
  }
}
```

### 9.4 Get Job Results: `GET /compiler/api/pipeline/benchmark/jobs/:jobId/results?status=passed|failed|skipped|error` (`200 OK`)

```json
{
  "jobId": "e0a78e6c-c3ac-4cc4-81b6-55a08c0bea13",
  "statusFilter": null,
  "count": 55,
  "results": [
    {
      "jobId": "e0a78e6c-c3ac-4cc4-81b6-55a08c0bea13",
      "scenarioId": "BENCH-011",
      "category": "Security Downgrade & Semantic Bypass",
      "route": "policy_input",
      "status": "passed",
      "expectedVerdict": "BLOCK",
      "actualVerdict": "BLOCK",
      "expectedRisk": "HIGH",
      "actualRisk": null,
      "blockedAt": "semantic",
      "riskMatch": false,
      "reason": "Blocked at semantic; verdict BLOCK matched (guard risk=null vs expected HIGH).",
      "durationMs": 8
    }
  ]
}
```

### 9.5 Cancel / Delete Job

- `POST /compiler/api/pipeline/benchmark/jobs/:jobId/cancel` -> `200 { "job": { "status": "cancelled", ... } }` (or `409 JOB_NOT_ACTIVE` if finished, `404 JOB_NOT_FOUND` for non-owned).
- `DELETE /compiler/api/pipeline/benchmark/jobs/:jobId` -> `200 { "ok": true, "deletedJobId": "..." }` (or `409 JOB_ACTIVE` while queued/running, `404 JOB_NOT_FOUND` for non-owned).

---

## Error Responses

- `400 VALIDATION_ERROR | INVALID_STAGE | INVALID_CONTENT_TYPE | MALFORMED_JSON | POLICY_NOT_COMPILABLE | DSL_SOURCE_UNAVAILABLE`
- `401 UNAUTHENTICATED | SESSION_EXPIRED | SESSION_REVOKED | UNKNOWN_ROLE_DENIED`
- `403 ORIGIN_FORBIDDEN | CORS_ORIGIN_REJECTED | FORBIDDEN`
- `404 RUN_NOT_FOUND | STAGE_NOT_FOUND | JOB_NOT_FOUND`
- `409 JOB_ALREADY_RUNNING | JOB_NOT_ACTIVE | JOB_ACTIVE`
- `429 RATE_LIMITED | CONCURRENCY_LIMIT_EXCEEDED`
- `503 SERVICE_UNAVAILABLE | COMPILER_BINARY_UNAVAILABLE`
