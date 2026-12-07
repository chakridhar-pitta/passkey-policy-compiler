# Integration Inventory (Step 0)

> Branch: `integration-real` (branched from checkpoint commit `a32da64` on `main`).  
> Scope: Empirical inventory of C++ engine CLI/JSON outputs, `web/Enhanced_Compiler.html` JS logic, and Alpine/musl static build feasibility.

---

## 1. Git Checkpoint

- Repo verified at `c:\Users\chakr\Password_Policy_Compiler\ON_PROJECT`.
- `.env.local`, `apps/passkey-auth/.env`, `apps/compiler-workspace/.env` confirmed ignored by `.gitignore` via `git check-ignore -v`.
- Committed pre-integration checkpoint on `main` (`a32da64`: 195 files changed) and checked out branch `integration-real`.

---

## 2. C++ Engine (`src/`, `build_and_run.bat`) Build & CLI Inventory

**Build command run:** `g++ -std=c++14 -O2 -I src src/*.cpp -o policy_compiler.exe` -> `EXIT=0` (33s, clean build).

### 2.1 CLI Modes & Observed Behavior (`src/main.cpp`)

All `--stage` runs used `--out-dir <dir>` (which `ensureDir` creates if missing). Full-compile runs default to writing `generated_validator.cpp` and `generated_bloom_manifest.json` in **CWD**. Corpus lookup order in `main.cpp`: `--breach-corpus` (or `data/breach_corpus.txt`, `breach_corpus.txt`, `CODE/breach_corpus.txt`), `--dictionary` (or `data/dictionary.txt`, `dictionary.txt`, `CODE/dictionary.txt`), plus `data/datasets/` in `bloom_filter.cpp`.

| Mode / Flags | Exact Command Tested | Exit | Reads | Writes | Time (ms) | Sample Output (JSON / stdout) |
| :--- | :--- | :---: | :--- | :--- | :---: | :--- |
| No args (help) | `.\policy_compiler.exe` | `0` | None | None | `411` | `Usage  : policy_compiler <policyfile> [options]` |
| `--simulate-attacks` | `.\policy_compiler.exe --simulate-attacks` | `0` | Built-in 28 cases | None | `57` | `3. DSL / C++ Code Injection : Sanitized, Detected & Blocked` |
| Full compile + `--password` + `--telemetry` | `.\policy_compiler.exe tests/policy_dsl2.txt --password P@ssw0rd123 --telemetry` | `0` | `tests/policy_dsl2.txt`, `data/dictionary.txt`, `data/breach_corpus.txt`, `data/datasets/*` | CWD: `generated_validator.cpp` (330,863 B), `generated_bloom_manifest.json` (7,029 B) | `392` | `440 lines` stdout; ends with `Recommended action: Reject password...` |
| Full compile + `--dictionary` + `--breach-corpus` | `.\policy_compiler.exe tests/policy_dsl2.txt --password MyStr0ng!Pass#72 --dictionary data/dictionary.txt --breach-corpus data/breach_corpus.txt` | `0` | Explicit dict/breach + `data/datasets/*` | CWD: `generated_validator.cpp`, `generated_bloom_manifest.json` | `261` | `224 lines` stdout; `Accept password - Satisfies all policy rules...` |
| Full compile (attack halt) | `.\policy_compiler.exe tests/test_attack_prompt_injection.txt` | `1` | Policy file | None | `72` | `[HALT] Pipeline terminated by AGENT-00-INPUT-GUARD` |
| Full compile (`--approve-repair A`) | `.\policy_compiler.exe tests/test_ambiguous.txt --approve-repair A --password Abcdef12!` | `0` | Policy + dict/breach/datasets | CWD: `generated_validator.cpp`, `generated_bloom_manifest.json` | `122` | `213 lines` stdout; applies `require uppercase 1` then evaluates |
| Full compile (semantic halt) | `.\policy_compiler.exe tests/test_contradiction.txt` | `1` | Policy file | None | `78` | `[HALT] Pipeline terminated by AGENT-03-SEMANTIC` |
| Interactive REPL (no `--password`) | `echo Q \| .\policy_compiler.exe tests/test_ambiguous.txt` | `1` | Policy + stdin (`A`/`B`/`Q` or password / `telemetry` / `exit`) | CWD artifacts if compile passes | `69` | Prompts `Please select an approved repair [A / B] or [Q] to abort:` |
| `--stage guard` (clean) | `.\policy_compiler.exe --stage guard --policy tests/policy_dsl2.txt --out-dir <d>` | `0` | Policy file | `<d>/guard_report.json` (331 B), `<d>/stage_result.json` (105 B) | `63` | `{"isAttack": false, "categoryName": "BENIGN_SAFE", "riskLevel": "SAFE", ...}` |
| `--stage guard` (attack) | `.\policy_compiler.exe --stage guard --policy tests/test_attack_prompt_injection.txt --out-dir <d>` | `1` | Policy file | `<d>/guard_report.json` (388 B), `<d>/stage_result.json` (107 B) | `92` | `stage_result.json`: `{"stage": "guard", "ok": false, "decision": "BLOCK"}` |
| `--stage lex` (clean / invalid) | `.\policy_compiler.exe --stage lex --policy tests/policy_dsl2.txt --out-dir <d>` (and `test_lexer_invalid.txt`) | `0` / `1` | Policy file | `<d>/tokens.json` (3,357 B / 6 B), `<d>/stage_result.json` | `67` / `100` | `[{"type": "Identifier", "lexeme": "minLength", "line": 4, "col": 1}, ...]` |
| `--stage parse` (clean) | `.\policy_compiler.exe --stage parse --policy tests/policy_dsl2.txt --out-dir <d>` | `0` | Policy file | `<d>/ast.json` (2,378 B), `<d>/stage_result.json` (99 B) | `67` | `{"nodeCount": 12, "nodes": [{"line": 4, "col": 1, "repr": "...", "nodeType": "LengthConstraint", ...}]}` |
| `--stage parse` (HITL / approved) | `.\policy_compiler.exe --stage parse --policy tests/test_ambiguous.txt --out-dir <d>` (and `--approve-repair A`) | `20` / `0` | Policy file | `<d>/ast.json` (31 B / 615 B), `<d>/stage_result.json` (525 B / 99 B) | `72` / `73` | `{"stage": "parse", "ok": false, "decision": "NEEDS_HUMAN", "candidates": [{"id": "A", ...}, {"id": "B", ...}]}` |
| `--stage semantic` (clean / contra) | `.\policy_compiler.exe --stage semantic --policy tests/policy_dsl2.txt --out-dir <d>` (and `test_contradiction.txt`) | `0` / `1` | Policy file | `<d>/constraints.json` (246 B / 228 B), `<d>/stage_result.json` | `61` / `60` | `{"minLength": 12, "maxLength": 32, ..., "blacklist": ["password", "admin"]}` |
| `--stage ir` | `.\policy_compiler.exe --stage ir --policy tests/policy_dsl2.txt --out-dir <d>` | `0` | Policy file | `<d>/ir.json` (389 B), `<d>/stage_result.json` (95 B) | `209` | `{"originalNodeCount": 12, "optimizedNodeCount": 12, "semanticEquivalence": true, ...}` |
| `--stage codegen` | `.\policy_compiler.exe --stage codegen --policy tests/policy_dsl2.txt --out-dir <d>` | `0` | Policy + dict/breach/datasets | `<d>/validator.cpp` (330,863 B), `<d>/stage_result.json` (106 B) *(removes `generated_bloom_manifest.json`)* | `241` | `{"stage": "codegen", "ok": true, "decision": "PROCEED", "artifact_file": "validator.cpp"}` |
| `--stage test` | `.\policy_compiler.exe --stage test --policy tests/policy_dsl2.txt --out-dir <d>` | `0` | Policy + dict/breach/datasets | `<d>/test_report.json` (3,007 B), `<d>/stage_result.json` (103 B) *(deletes tmp `validator.cpp` & manifest)* | `300` | `{"conformance_rate": 100, "tests_total": 14, "tests_passed": 14, "all_passed": true, "test_cases": [...]}` |
| `--stage audit` | `.\policy_compiler.exe --stage audit --policy tests/policy_dsl2.txt --out-dir <d>` | `0` | Policy + dict/breach/datasets | `<d>/audit_report.json` (1,418 B), `<d>/stage_result.json` (108 B) *(deletes tmp `.cpp` & manifest)* | `274` | `{"gate2_passed": true, "decision": "APPROVE", "checklist": [8 items]}` |
| Invalid `--stage` / missing `--out-dir` | `--stage bogus ...` / `--stage guard` (no `--out-dir`) | `1` / `1` | Policy file | None | `261` / `71` | stderr: `[ERROR] Unknown stage: bogus` / `[ERROR] --out-dir is required in stage mode` |

**All `tests/*.txt` full-compile sweep (`--password "MyStr0ng!Pass#72"`, `"Q"` on stdin):**  
- `EXIT=0`: `policy.txt` (144ms), `policy_dsl2.txt` (297ms), `test_fintech_banking.txt` (314ms), `test_hipaa_healthcare.txt` (244ms), `test_nist_sp800_63b.txt` (520ms), `test_optimization.txt` (184ms), `test_pci_dss_v4.txt` (187ms), `test_practical_edge_cases.txt` (224ms).  
- `EXIT=1`: `test.txt` (101ms, intentional negative suite), `test_ambiguous.txt` (69ms, aborted via `Q`), `test_attack_prompt_injection.txt` (60ms, Agent 0 halt), `test_contradiction.txt` (65ms, Agent 3 halt), `test_lexer_invalid.txt` (63ms, Agent 1 halt), `test_syntax_repair.txt` (127ms, ambiguous `require uppercase` aborted via `Q`).

### 2.2 Machine-Readable JSON Gap Analysis (`--stage` outputs)

- **NFA/DFA states, transitions, accepting/reject states, minimized DFA:** **MISSING from `ir.json` and all `--stage` JSON.** `ir.json` only writes node counts, `semanticEquivalence`, and the 4 IR structs (`length`, `charClass`, `pattern`, `security`). `PolicyIRAgent` internally computes `synthesizedDfa` (`DFA::startState`, `DFA::states[]` with `id`, `isRejectState`, `transitions[128]`, `rawDfaStateCount`) and `AutomataMetrics` (`nfaStateCount`, `rawDfaStateCount`, `minDfaStateCount`, `compressionRatio`), and `CodegenAgent` emits C++ arrays inside `validator.cpp`, but none is serialized to JSON.
- **Bloom filter metrics in `--stage`:** **MISSING from `--stage` JSON.** `CodegenAgent` writes `generated_bloom_manifest.json` during execution, but `src/main.cpp` explicitly deletes it (`remove((outDir + "/generated_bloom_manifest.json").c_str())`) in `--stage codegen` (line 434), `--stage test` (line 483), and `--stage audit` (line 564). Only full-compile mode retains `generated_bloom_manifest.json` in CWD.
- **Agent O-A-D-A-V telemetry trace in machine-readable JSON:** **MISSING.** `AgentTelemetryRecord` (`agentId`, `stage`, `inputSummary`, `observation`, `decision`, `actionTaken`, `evidence`, `confidence`, `resultStatus`, `timestamp`) is only printed as box-drawing stdout text via `--telemetry` in full-compile mode; `--stage` mode neither collects orchestrator telemetry nor writes a `telemetry.json`.

---

## 3. `web/Enhanced_Compiler.html` JS Architecture & Separability

**Is it a JS re-implementation?** **Yes.** `web/Enhanced_Compiler.html` (10,091 lines) re-implements the entire compiler front-end, threat guard, Bloom filter, Leetspeak/Damerau-Levenshtein finder, password evaluator, C++ codegen preview, and benchmark runner in client-side JS. Notably, `synthesizeAutomataData(c)` uses analytical state-count formulas (including a hardcoded branch `395 -> 394` for `policy_dsl2` defaults) and builds up to 40 display states rather than running true Thompson NFA + Hopcroft DFA minimization (`src/automata.cpp`), and `runBatchTestSuite()` jitters `timeMs` on an embedded 100-item `TEST_CASES_DATA` array.

**Is it separable from the UI?** **Partially, with refactoring.** Pure computation functions (`tokenize`, `parse`, `semantic`, `analyzePolicy`, `generateCppCode`, `synthesizeAutomataData`, `initBloomFilterEngine`, `queryBloomFilter`, `damerauLevenshteinDistance`, `detectPatterns`, `evaluatePolicyThreat`, `evaluateBenchmarkScenario`) can be extracted cleanly. However, the orchestrators (`runCompile`, `evaluateCurrentPassword`, `syncBlocklistAndBloomPanels`, `runFullAttackBenchmarkSuite`) are tightly coupled to DOM IDs (`document.getElementById`, `innerHTML`, `alert`, `localStorage`).

### Main JS Functions & Data Dependencies by Tab

| Module / Tab | Main JS Functions | Data Files / Storage Used |
| :--- | :--- | :--- |
| **Header / Global** | `switchAcademicModule`, `openReportModal`, `downloadReportJson`, `downloadReportMarkdown`, `openDiagramModal`, `showCyberToast` | `web/nitw_crest_web.png`, `docs/images/*.png` (if modal opened), Google Fonts |
| **Tab 1: Compiler** (`#module-compiler`) | `loadPreset`, `clearEditor`, `updateLineNumbers`, `evaluatePolicyThreat`, `updateThreatBannerUI`, `tokenize`, `parse`, `approveParserCandidate`, `rejectParserRepair`, `semantic`, `analyzePolicy`, `generateCppCode`, `runCompile` | Inline `presets` object, DOM `#policyInput` |
| **Tab 2: Password Test** (`#module-tester`) | `fillTestPassword`, `generateCompliantPassword`, `togglePasswordVisibility`, `evaluateCurrentPassword`, `detectPatterns`, `checkDictionary`, `calculateScore`, `getEntropyTier`, `updateVerdictBanner` | Compiled `compiledConstraints`, `EMBEDDED_3000_BLOCKLIST`, `localStorage` (`policy_compiler_custom_blocklist`) |
| **Logs Dock 1: Agent Telemetry** | `recordTelemetry`, `switchDockTab` | In-memory `globalTelemetryRecords` |
| **Logs Dock 2: Diagnostics** | `filterDiagnostics`, `renderDiagnosticsList`, `copyDiagnosticsText`, `buildTerminalBox` | In-memory `diagnosticsStore` |
| **Logs Dock 3: Security Analysis** | `renderSecurityAnalysisPanel`, `renderPolicyAnalysis` | Computed metrics from `evaluateCurrentPassword` |
| **Logs Dock 4: Blocklist & Bloom Filter** | `initBloomFilterEngine`, `hashFnv1a64Js`, `hashMurmurMix64Js`, `queryBloomFilter`, `runSmartFinder`, `damerauLevenshteinDistance`, `syncBlocklistAndBloomPanels`, `checkStandardsBlocklist`, `importBackendManifest`, `addBlocklistEntry`, `removeBlocklistEntry`, `saveBlocklistChanges`, `simulateBloomFalsePositiveTest` | Inline `EMBEDDED_3000_BLOCKLIST` (3,000 keys, `m=43133`, `k=10`), `EMBEDDED_DATASET_MANIFEST`, `EMBEDDED_CATEGORIES`, `localStorage`, optional uploaded `generated_bloom_manifest.json` |
| **Logs Dock 5: Automata DFA & AST/IR** | `synthesizeAutomataData`, `updateAutomataInspector`, `renderMatrixTableSlice`, `updateAutomataTrace`, `buildAstHierarchy`, `renderAstVisualSvg`, `renderAstTree`, `synthesizeTacInstructions`, `renderQuadrupleTableHtml`, `renderIrTree` | `compiledConstraints`, `currentAutomataData` |
| **Logs Dock 6: Generated Code** | `generateCppCode`, `copyGeneratedCode`, `downloadGeneratedCode` | `compiledConstraints` |
| **Logs Dock 7: Tokens** | `renderTokensUI` | `compiledTokens` |
| **Logs Dock 8: Test Results** | `renderTestDashboard`, `renderTestMetrics`, `renderTestTable`, `runBatchTestSuite`, `exportTestSuite`, `resetTestFilters` | Inline 100-entry `TEST_CASES_DATA` (does **not** load root `test_cases_100.json`) |
| **Logs Dock 9: Compiler Log** | Inline `addLog` inside `runCompile()` | Streaming DOM rows in `#compilerLogStream` |
| **Tab 4: Benchmark** (`#module-benchmark`) | `initializeBenchmarkSuite`, `runFullAttackBenchmarkSuite`, `evaluateBenchmarkScenario`, `resetBenchmarkResults`, `applyBenchmarkFilters`, `renderBenchmarkTable`, `openScenarioDetailModal`, `exportBenchmarkCsv` | `web/benchmark_scenarios.js` (`window.benchmarkScenarios`, 55 vectors) |

---

## 4. Alpine/musl (`-static`) Build Check

- **Source portability check (`src/*.h`, `src/*.cpp`):** Only `src/main.cpp` (lines 9–15) has `#ifdef _WIN32` (`<direct.h>` / `_mkdir`), with a standard POSIX `#else` branch (`<sys/stat.h>` / `mkdir(d, 0755)`). No Windows-only libraries are used elsewhere.
- **Throwaway container test result:** **BLOCKED by Docker container `apk` I/O stall (not a C++ compile error).**
  - Attempt 1: `docker run --rm -v "${PWD}\src:/src:ro" alpine:latest sh -c "apk add --no-cache g++ ..."` pulled `alpine:latest` (`sha256:69447917...`) cleanly, then `apk add` stalled with an empty `/var/cache/apk/`.
  - Attempt 2 (`--network host`, `timeout 45`): `apk` downloaded packages (`(1/16)`–`(14/16)` `gcc 15.2.0-r9`), then was killed by `timeout 45`.
  - Attempt 3 (`--network host`, no `timeout`): `apk` hit `ERROR: gcc-15.2.0-r9: failed to extract usr/bin/lto-dump: I/O error` at step `(14/16)`, continued `(15/16)` `musl-dev`, `(16/16)` `g++`, and hung in `apk add` before reaching `g++`. Container `0f5a49ed47b9` was removed.
- **Hypothesis & Status:** Source code appears POSIX-compatible, so `g++ -std=c++14 -O2 -static` on Alpine/musl is expected to compile cleanly once `g++` installs without Docker Desktop overlayfs I/O failure (`UNSURE` until a clean `apk` install completes or a multi-stage `Dockerfile` build with `alpine` + `g++` is tested without I/O contention).
