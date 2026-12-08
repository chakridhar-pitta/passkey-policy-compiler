# Demo Script & Presenter Walkthrough

## Prerequisites

Start the 4-container local stack (`ppc-local-postgres`, `ppc-local-passkey-auth`, `ppc-local-compiler-workspace`, `ppc-local-caddy`) with:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
```

Wait for `Stack ready (4/4 healthy)`, then open `https://app.localtest.me/register`.

---

## Click Path & What Each Step Proves

1. **Register Passkey (`https://app.localtest.me/register`)**
   - Enter an email/display name and complete WebAuthn registration with a hardware passkey or Chromium virtual authenticator.
   - Confirms signing in lands on `/account`, establishing an opaque `__Host-session` cookie issued by `passkey-auth` and verified server-side across apps via PostgreSQL (`@passkey-auth/auth-session`).

2. **Open Compiler Studio & Compile (`https://app.localtest.me/compiler` -> `Compiler` tab)**
   - Review or adjust the preloaded DSL 2.0 sample (`minLength`, `maxLength`, `require`, `forbid`, `blacklist`, `strength minimum`) and click **Compile policy** (`POST /compiler/api/pipeline/compile`).
   - Proves the Next.js backend executes the native C++ binary cleanly via `execFile` (`shell: false`), displays the Guard Gate decision, semantic constraints/errors with line info, Verdict (`COMPILED` vs `BLOCKED`), and triggers private C++ validator download with recent-passkey step-up (`403 STEP_UP_REQUIRED` if stale > 300s).

3. **Logs Tab & All 9 Sub-Tabs (`Logs` tab -> select run)**
   - **`Telemetry/Diagnostics`** (`GET .../stages/telemetry`): Proves bounded execution of the C++ O-A-D-A-V agents and diagnostic line reporting.
   - **`Tokens`** (`GET .../stages/tokens`): Proves lexical boundary scanning and token typing.
   - **`AST`** (`GET .../stages/ast`): Proves recursive-descent DSL 2.0 grammar parsing into a typed constraint tree.
   - **`IR`** (`GET .../stages/ir`): Proves intermediate representation lowering and rule normalization.
   - **`Automata`** (`GET .../stages/automata`, lazy-fetched via `{ fetchUrl, metrics }`): Proves subset construction and Hopcroft DFA state minimization without bloating the initial compile response.
   - **`Generated Code`** (read-only code viewer with copy, backed by private artifact download / validator stage): Proves hardened C++ validator synthesis (volatile scrubbing, bounded buffers, no plaintext leaks).
   - **`Security`** (`.../stages/guard` & `.../stages/audit`): Proves Dual Security Gates (`Gate 1` Semantic + `Gate 2` 6-point generated code audit).
   - **`Blocklist & Bloom`** (`.../stages/validator` Bloom manifest / live `evaluate` results): Proves 3,000-entry Kirsch-Mitzenmacher Bloom filter provenance + exact lookup (`FPR ~0.1%`); displays honest unavailability when a stage does not return blocklist telemetry rather than fabricating metrics.
   - **`Test Results`** (`POST /compiler/api/pipeline/test-suite`, suite selector `curated` vs `stress`): Proves single-process batch conformance — `72/72` on `curated` vs `71/100` on `stress`.

4. **Password Test (`Password Test` tab)**
   - Evaluate a strong candidate (`ACCEPT`) and a weak/blacklisted candidate (`REJECT`) (`POST /compiler/api/pipeline/evaluate`).
   - Proves masked input, immediate post-submit clearing, zero plaintext persistence/logging, and honest `429` rate-limit handling (`30/min`).

5. **Attack Simulator (`Attack Simulator` tab)**
   - Run **Simulate Attacks** (`POST /compiler/api/pipeline/simulate-attacks`) and inspect the 28-case table (`TP = 18`, `TN = 10`, `FP = 0`, `FN = 0`).
   - Proves prompt injection, DSL/C++ injection, security downgrade, backdoor, and DoS detection across all 5 threat taxonomies.

6. **Benchmark (`Benchmark` tab)**
   - Start a background 55-scenario benchmark (`POST /compiler/api/pipeline/benchmark/jobs`), watch backoff polling progress, filter `passed` / `failed` / `skipped`, and check separate `risk_match` reporting (`45 passed / 0 failed / 10 skipped`).

7. **Run History (`Run History` section -> `Open` / `Delete`)**
   - Navigate keyset-paginated persisted runs (`GET /compiler/api/pipeline/runs`), reload an earlier run's logs, and click `Delete` (`DELETE /compiler/api/pipeline/runs/:runId`) to verify owner-scoped cleanup.

---

## Logs Tour

Visual tour of the 4 redesigned light-enterprise Logs sub-tabs (captured at `1280px` from a live compiled DSL 2.0 run):

1. **Telemetry/Diagnostics** (`docs/screenshots/logs-telemetry.png`): Displays the 4 summary KPI tiles, sequential Agent `0–7` execution timeline, `All` / `Issues only` filter chips, diagnostic text search, expandable evidence (`Show more`), and raw JSON drawer.
2. **Tokens** (`docs/screenshots/logs-tokens.png`): Shows the summary strip with per-type pastel counts, ordered token stream chips with `Line:Col` hover/focus tooltips, token legend, and collapsed `Details` table with type filter.
3. **AST & IR** (`docs/screenshots/logs-ast-ir.png`): Pairs the custom SVG tidy Syntax Tree (pan/zoom, subtree collapse, node search, `Graph | Outline` toggle, SVG/PNG/JSON export, `Node details` card) beside grouped canonical IR constraint tables and `Raw IR JSON`.
4. **Automata** (`docs/screenshots/logs-automata.png`): Renders real DFA/NFA KPIs, curved-arrow SVG DFA state diagram (with 40-state focus mode and state selector on large 394-state policies), collapsed `Transition table` (25-row pagination + search), and raw JSON drawer.

---

## Known Gaps (Honest System Boundaries)

- **`ACCEPT`/`REJECT` Only:** The C++ engine emits binary `ACCEPT` or `REJECT` verdicts on password evaluation; there is no intermediate `WARN` tier.
- **Stress Suite (`71/100`):** While `tests/data/test_cases_curated.json` matches **`72/72` (`100%`)**, the legacy 100-case fixture (`tests/data/test_cases_100_stress.json`) matches **`71/100`** (`29` mismatches from stricter/differing baseline rule expectations, unsupported `WARN` cases, unimplemented heuristic detectors such as reversed words/arbitrary substrings, and UTF-8 byte vs char length assumptions).
- **10 Skipped Benchmark Scenarios:** Out of 55 scenarios in `benchmark-scenarios.json`, **`45` pass**, **`0` fail**, and **`10` are skipped** (`8` `generated_code` backdoor audit scenarios and `2` `password_validation` runtime edge scenarios that are outside the `policy_input` compile-time CLI route).
- **`resilient/` Python Pipeline Not Connected:** The Python zero-trust orchestration prototype (`resilient/`, `cli.py`, SQLite WAL ledger, Gate-A/Gate-B/Gate-P) is standalone and verified separately by unit tests (`tests/test_resilient.py`); it is not wired into the live Docker/Next.js/C++ web workspace.
