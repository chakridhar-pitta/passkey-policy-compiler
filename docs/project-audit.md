# Repository Project Audit

**Repository root:** `c:\Users\chakr\Password_Policy_Compiler\ON_PROJECT`  
**Audit scope:** Read-only inspection of the repository layout, subsystems, generated artifacts, caches, duplicates/obsolete references, and isolation boundary for a future passkey-authentication application.

---

## 1. Current Subsystems Overview

### 1.1 C++ Password-Policy Compiler (`src/`)

The core compiler is an autonomous multi-agent C++14 application (built with `g++ -std=c++14 -O2 -I src src/*.cpp -o policy_compiler.exe` per `build_and_run.bat`; `README.md` also describes it as C++14-or-newer / C++20 in its tree summary).

- **Entry point & CLI (`src/main.cpp`)**:
  - Full compilation & interactive/non-interactive evaluation: `policy_compiler.exe <policyfile> [--password <pwd>] [--telemetry] [--dictionary <path>] [--breach-corpus <path>] [--approve-repair <X>]`
  - Built-in attack simulation suite: `policy_compiler.exe --simulate-attacks`
  - Single-stage JSON artifact mode (used by the Python resilient workers and gates): `policy_compiler.exe --stage <guard|lex|parse|semantic|ir|codegen|test|audit> --policy <file> --out-dir <dir> [--approve-repair X]`
  - Emits `generated_validator.cpp` (default target path in `AgenticOrchestrator::compilePolicy`) and `generated_bloom_manifest.json`.
- **Orchestrator & 8 Agents (Agent 0–7, O-A-D-A-V loop)**:
  - `src/agentic_orchestrator.{h,cpp}`, `src/agent_types.h`: Coordinates the pipeline, Dual Security Gates (Gate #1 Semantic Satisfiability, Gate #2 Secure Codegen), and telemetry logging.
  - **Agent 0 (`src/agent_attack_detector.{h,cpp}`)**: Pre-lexical Policy Security Guard & Attack Shield (prompt injection, security downgrade, oversized input).
  - **Agent 1 (`src/agent_lexer.{h,cpp}`, `src/lexer.{h,cpp}`, `src/token.h`)**: Tokenization and literal sanitization.
  - **Agent 2 (`src/agent_parser.{h,cpp}`, `src/parser.{h,cpp}`, `src/ast.h`)**: Recursive-descent parsing, typed AST, syntax self-repair, and human-in-the-loop ambiguity resolution (`A`/`B` repair candidates).
  - **Agent 3 (`src/agent_semantic.{h,cpp}`, `src/semantic.{h,cpp}`, `src/diagnostics.{h,cpp}`)**: Security Gate #1 — semantic checks and policy satisfiability verification.
  - **Agent 4 (`src/agent_policy_ir.{h,cpp}`, `src/ir.{h,cpp}`, `src/ir_analyzer.{h,cpp}`, `src/automata.{h,cpp}`)**: Policy IR optimization and regex-to-NFA/DFA construction with Hopcroft DFA minimization.
  - **Agent 5 (`src/agent_codegen.{h,cpp}`, `src/codegen.{h,cpp}`, `src/bloom_filter.{h,cpp}`)**: Security Gate #2 — hardened C++ validator synthesis with 64-bit FNV-1a + MurmurMix double-hashed static Bloom filter, exact binary-search verification, bounded input, and memory scrubbing.
  - **Agent 6 (`src/agent_validation.{h,cpp}`)**: Validation oracle generating equivalence partitions and conformance checks.
  - **Agent 7 (`src/agent_security_audit.{h,cpp}`, `src/leetspeak.{h,cpp}`, `src/neurosymbolic.{h,cpp}`)**: Leetspeak normalization, breach/dictionary evaluation, and Shannon entropy neuro-symbolic scoring.
- **Data & Policy Inputs**:
  - `data/dictionary.txt` (23 lines) and `data/breach_corpus.txt` (3,006 lines / 3,000 deduplicated keys).
  - `data/datasets/` (7 category `.txt` files totaling 3,000 entries + `dataset_manifest.json` v3.2.0).
  - `tests/*.txt` (13 DSL policy fixtures and attack/compliance vectors) and `tests/test_security_cases.cpp` (11-test C++ integration suite for Bloom filter & Leetspeak analyzer).

---

### 1.2 Python Resilient Pipeline (`resilient/`, `cli.py`, `cli.bat`, `demo_faults.py`)

A zero-trust distributed job orchestration layer wrapping `policy_compiler.exe --stage ...` with isolated worker processes, cryptographic provenance, and crash recovery.

- **CLI Entry Points**:
  - `cli.py` (invoked directly via Python or via Windows wrapper `cli.bat`) delegates to `resilient/cli.py`.
  - Commands: `init`, `submit <policy>`, `status <job>`, `approve <job> <A|B>`, `isolate <Gate-A|Gate-B|Gate-P>`, `verify <release_dir>`.
- **Core Modules (`resilient/`)**:
  - `resilient/coordinator.py`: Agent 0 intake coordinator (zero approval power); submits policy and runs intake consensus.
  - `resilient/gates.py`: Multi-gate intake defense (`>= 2 of 3 PASS`, `Gate-P` mandatory, plus degraded isolation mode):
    - `Gate-A`: Invokes C++ `policy_compiler --stage guard`.
    - `Gate-B`: Pure-Python default-deny allowlist grammar parser (64 KB max, ASCII printable only, rejects control/bidi/zero-width Unicode).
    - `Gate-P`: Invokes C++ `policy_compiler --stage lex` and `parse`.
  - `resilient/ledger.py`: SQLite WAL-mode ledger (`resilient.db` by default) with an append-only SHA-256 hash chain (`prev_hash` -> `event_hash`), strict `TRANSITION_TABLE`, `ROLE_PERMISSIONS`, `STAGE_ARTIFACTS`, and nonce replay deduplication.
  - `resilient/envelope.py`: Generates/loads local HMAC-SHA256 role keys (`keys/<role>.key`) and signs/verifies task envelopes, result envelopes, and gate votes.
  - `resilient/broker.py`: Deterministic broker managing atomic leases, lease-expiry watchdog recovery, stage transitions, and release triggering.
  - `resilient/worker.py`: Isolated single-stage worker process (`lexer`, `parser`, `semantic`, `ir`, `codegen`, `tester`, `auditor`) enforcing input/output SHA-256 artifact chaining.
  - `resilient/releaser.py`: Verifies the entire ledger hash chain, continuous artifact hash chain, and Gate-1/Gate-2 approvals before signing `release/<job_id>/manifest.sig` (`verify_release` performs independent offline verification).
- **Tests & Demo**:
  - `tests/test_resilient.py`: `unittest` suite covering WAL mode, event hash-chain tamper detection, nonce deduplication, transition enforcement, Gate-B allowlist/Unicode checks, and full end-to-end release + tamper verification.
  - `demo_faults.py`: 5-scenario multi-process fault-injection benchmark (coordinator kill, forged approvals/compromised Gate-A, mid-codegen worker kill, artifact tampering, broker kill & restart).

---

### 1.3 Static HTML Compiler Studio (`web/`)

A pure client-side static HTML/CSS/JS educational studio and verification harness.

- **Primary Studio (`web/Enhanced_Compiler.html`)**:
  - 10,091 lines (~516 KB) single-page application loading `web/benchmark_scenarios.js` (`55` sanitized security/resilience vectors) and `web/nitw_crest_web.png`, plus Google Fonts `<link>` tags.
  - Implements a client-side JavaScript simulation of the policy compiler stages, manual password evaluation lab, SVG DFA state diagram, AST/IR viewer, diagnostics panel, and embedded 3,000-entry blocklist + JS Kirsch-Mitzenmacher Bloom filter.
  - **Persistence & Network Capabilities**: Uses **only** `localStorage` (`policy_compiler_custom_blocklist`) for user-added blocklist strings. Contains **zero** `fetch()`, `XMLHttpRequest`, `WebSocket`, `navigator.credentials`, or `PublicKeyCredential` calls.
- **Verification & Auxiliary Web Files**:
  - `web/generate_verification.py`: Extracts the `<script>` block from `web/Enhanced_Compiler.html` and injects hidden mock DOM nodes + 6 automated JS checks to generate `web/test_compiler_verification.html`.
  - `web/test_compiler_verification.html`: Generated HTML verification runner (~399 KB).
  - `web/test_suite_standalone.html`: Standalone HTML Smart Blocklist & Bloom Filter test page (~25 KB) referencing `web/dataset_bundle.js`.
  - `web/dataset_bundle.js`: Generated JS array bundle (~69 KB) of the 3,000-entry weak-password dataset.
  - `web/verify_all_requirements.py`: Python script running 9 string/regex assertions against `web/Enhanced_Compiler.html`.

> **Critical Security Reality Check:**  
> `web/Enhanced_Compiler.html` is a **static client-side compiler visualization and password-rule tester**. It **cannot** provide real authentication: it has no backend server, no Relying Party (RP) identity or origin-bound WebAuthn ceremony, no cryptographic challenge lifecycle, no persistent credential public-key storage, no user identity/session store, and no secure-context enforcement (it is designed to be opened directly from disk). Do **not** build real authentication inside `web/`.

---

## 2. Generated Files, Binaries, Caches, Editor Metadata, Test Outputs & Duplicate/Obsolete Assets

### 2.1 Compiled Binaries & Compiler-Emitted Outputs (Untracked, Gitignored)

| Path | Size | Status | Notes |
| :--- | ---: | :--- | :--- |
| `policy_compiler.exe` | 1,133,827 B | Gitignored | Compiled Windows MinGW executable produced by `g++` / `build_and_run.bat`. |
| `generated_validator.cpp` | 330,863 B | Gitignored | C++ validator source emitted at repo root by running `policy_compiler.exe`. |
| `generated_bloom_manifest.json` | 7,029 B | Gitignored | Bloom filter provenance manifest emitted alongside `generated_validator.cpp`. |

### 2.2 Caches & Python Bytecode (Untracked, Gitignored)

| Path | Count / Size | Status | Notes |
| :--- | :--- | :--- | :--- |
| `.cache/clangd/index/` | 45 files (~147 KB) | Gitignored | Local clangd symbol index (`.idx` files and `.gitignore`). |
| `resilient/__pycache__/` | 8 `.pyc` files (~95 KB) | Gitignored | Python 3.14 (`cpython-314`) bytecode compiled from `resilient/*.py`. |

### 2.3 Editor / IDE Metadata & Stale Toolchain Config

| Path | Status | Notes |
| :--- | :--- | :--- |
| `.vscode/c_cpp_properties.json` | Gitignored | VS Code C/C++ IntelliSense config pointing to `C:/MinGW/bin/g++.exe`. |
| `.vscode/settings.json` | Gitignored | VS Code C/C++ and `clangd.arguments` settings. |
| `compile_commands.json` | Gitignored | **Stale paths:** all entries hardcode `C:/Users/chakr/Password_Policy_Compiler/02_ENHANCED_PROJECT` instead of `ON_PROJECT`. |
| `.clangd` | **Tracked in git** | Hardcodes MinGW 32-bit GCC 6.3.0 system header paths (`C:/MinGW/lib/gcc/mingw32/6.3.0/...`). |

### 2.4 Generated Test & Verification Outputs / Runtime Workspaces

| Path | Size / Status | Notes |
| :--- | :--- | :--- |
| `test_cases_100.json` | 36,194 B (Tracked) | Generated by `generate_100_tests.py`; currently **not imported or read** by any file in `src/`, `resilient/`, `tests/`, `tools/`, or `web/`. |
| `web/test_compiler_verification.html` | 398,760 B (Tracked, modified in working tree) | Machine-generated by `web/generate_verification.py` from `web/Enhanced_Compiler.html`. |
| `web/test_suite_standalone.html` | 25,354 B (Tracked) | Standalone HTML test harness loading `web/dataset_bundle.js`. |
| Runtime resilient dirs (`keys/`, `release/`, `resilient_workspace/`, `demo_workspace/`, `*.db`, `*.db-wal`, `*.db-shm`) | Not currently on disk (Gitignored) | Created at runtime when running `cli.py` or `demo_faults.py`. |

### 2.5 Duplicate, Overlapping, or Stale-Referenced Assets

- **`web/dataset_bundle.js` (69,273 B, Tracked)**: Generated by `tools/generate_dataset_curation.py`. Duplicates the 3,000-entry corpus already stored in `data/breach_corpus.txt` and `data/datasets/*.txt`, and also already embedded inline inside `web/Enhanced_Compiler.html`. Currently referenced **only** by `web/test_suite_standalone.html`.
- **`data/breach_corpus.txt` vs `data/datasets/*.txt`**: Both hold the same 3,000 canonical keys (consolidated vs 7 category files), both generated by `tools/generate_dataset_curation.py`. Keep both if `src/bloom_filter.cpp` and `tests/test_security_cases.cpp` load both; do not manually edit one without regenerating via `tools/generate_dataset_curation.py`.
- **`web/nitw_crest_web.png` (47,556 B) vs `docs/images/nitw_crest_official.png` (287,626 B)**: Web-resized vs full-resolution crest image; `web/Enhanced_Compiler.html` uses the former and `README.md` uses the latter.
- **Stale pre-rename references**:
  - `compile_commands.json` references `C:/Users/chakr/Password_Policy_Compiler/02_ENHANCED_PROJECT`.
  - `README.md` line 87 links to `file:///c:/Users/chakr/Password_Policy_Compiler/02_ENHANCED_PROJECT/web/Enhanced_Compiler.html`.
  - `src/main.cpp` and `tests/test_security_cases.cpp` retain legacy `CODE/` fallback lookup paths (`CODE/breach_corpus.txt`, `CODE/dictionary.txt`).
- **Legacy C++ compatibility wrappers (`src/`)**:
  - `src/codegen.{h,cpp}` is an 8-line wrapper forwarding `CodeGenerator::generate()` to `CodegenAgent`.
  - `src/diagnostics.{h,cpp}` and `src/ir_analyzer.{h,cpp}` provide `Diagnostic` / `IRAnalyzer` compatibility typedefs alongside `PolicyAnalyzer` and `DiagnosticsEngine`. All `src/*.cpp` files are compiled together by `build_and_run.bat`; keep them in `src/` unless refactoring the C++ compiler itself.

### 2.6 Current Uncommitted Working-Tree State (Observed via `git status`)

- Modified (unstaged): `README.md`, `web/Enhanced_Compiler.html`, `web/test_compiler_verification.html`.
- Untracked (not ignored): `tools/verify_enhanced_features.py`.

---

## 3. Safest Location & Target Structure for a Real Passkey-Authentication Application

### 3.1 Why `apps/passkey-auth/` Is the Safest Isolation Boundary

A real Passkey (WebAuthn / FIDO2) application requires:
1. **A real Relying Party (RP) backend server** (challenge generation with CSPRNG, origin and `rpId` validation, CBOR/COSE attestation & assertion signature verification, sign-count / backup-flag tracking, and `HttpOnly`/`Secure`/`SameSite` session cookies or tokens).
2. **A database / persistent credential store** (users, `credential_id`, COSE public key, transports, sign count, challenges with short TTL).
3. **A dedicated frontend served over HTTPS or `http://localhost`** (WebAuthn `navigator.credentials.create()` / `navigator.credentials.get()` requires a Secure Context and fails on `file://` or mismatched RP origins).
4. **Independent dependencies and build/runtime tooling** (e.g., Node/TypeScript or Python/FastAPI + `@simplewebauthn` or `py_webauthn`, SQLite/Postgres, `.env` secrets) that must not pollute the zero-dependency C++14 compiler (`src/`), the Python resilient compiler pipeline (`resilient/`), or the static educational studio (`web/`).

Placing the new system at **`apps/passkey-auth/`** guarantees zero path, port, dependency, or gitignore collisions with the existing password-policy compiler and allows optional, explicit future integration (for instance, invoking `policy_compiler.exe` or consuming a compiled validator only if fallback/recovery passwords are ever enabled) without coupling the two codebases.

### 3.2 Recommended Target Structure

```text
ON_PROJECT/
├── src/                          # [PRESERVE] C++14 8-agent password-policy compiler
├── resilient/                    # [PRESERVE] Python zero-trust orchestration pipeline
├── data/                         # [PRESERVE] Dictionary, breach corpus & curated datasets
├── tests/                        # [PRESERVE] Policy DSL fixtures, C++ & Python test suites
├── tools/                        # [PRESERVE] Dataset curation & web feature verification scripts
├── web/                          # [PRESERVE] Static HTML compiler studio (educational UI only)
├── docs/                         # [PRESERVE] Architecture diagrams, screenshots & project-audit.md
├── apps/
│   └── passkey-auth/             # [NEW - ISOLATED] Independent real WebAuthn/FIDO2 passkey app
│       ├── backend/              # RP server, WebAuthn ceremony endpoints, session & DB layer
│       ├── frontend/             # WebAuthn client UI (navigator.credentials), served via localhost/HTTPS
│       ├── tests/                # Unit & WebAuthn ceremony integration tests
│       └── README.md             # Independent setup, RP config, and run instructions
├── build_and_run.bat             # [PRESERVE] C++ compiler build script
├── cli.py / cli.bat              # [PRESERVE] Resilient pipeline CLI entry point
├── demo_faults.py                # [PRESERVE] Fault-injection benchmark script
├── generate_100_tests.py         # [PRESERVE] Test case generator (or move to tools/ later)
├── .clangd                       # [PRESERVE / UPDATE] Clangd compiler flags
├── .gitignore                    # [PRESERVE / EXTEND] Ignore apps/passkey-auth/.env, node_modules, DBs, etc.
└── README.md                     # [PRESERVE] Root documentation
```

---

## 4. Concise Cleanup Lists

### 4.1 Safe to Remove

All items below are either reproducible build/compiler outputs, caches, stale IDE metadata, or machine-regenerable artifacts (verify whether you want to keep `tools/verify_enhanced_features.py` before cleaning; it is **not** in this removal list because it is an untracked verification script):

- `policy_compiler.exe` — reproducible binary rebuilt by `g++ -std=c++14 -O2 -I src src/*.cpp -o policy_compiler.exe`.
- `generated_validator.cpp` — regenerated whenever `policy_compiler.exe <policy>` runs.
- `generated_bloom_manifest.json` — regenerated alongside `generated_validator.cpp`.
- `.cache/` (including `.cache/clangd/index/*.idx`) — regenerated automatically by `clangd`.
- `resilient/__pycache__/` — regenerated automatically by Python on import/execution.
- `compile_commands.json` — stale (`02_ENHANCED_PROJECT` paths) and gitignored; regenerate if needed for `ON_PROJECT`.
- `.vscode/` — local editor metadata (gitignored; remove only if resetting local VS Code workspace config).
- Any runtime resilient outputs if created later: `keys/`, `release/`, `resilient_workspace/`, `demo_workspace/`, `*.db`, `*.db-wal`, `*.db-shm`.
- *(Optional, only if retiring unused generated JSON)* `test_cases_100.json` — regenerable via `python generate_100_tests.py` (currently tracked in git, so remove only deliberately).

### 4.2 Must Preserve

- **C++ Compiler Source & Build**: `src/` (all `.h` and `.cpp` files), `build_and_run.bat`.
- **Resilient Pipeline**: `resilient/` (all `.py` modules and `resilient/README.md`), `cli.py`, `cli.bat`, `demo_faults.py`.
- **Datasets & Policy Tests**: `data/` (`dictionary.txt`, `breach_corpus.txt`, `datasets/`), `tests/` (all `.txt`, `test_resilient.py`, `test_security_cases.cpp`).
- **Static Web Studio & Verification Scripts**: `web/Enhanced_Compiler.html`, `web/benchmark_scenarios.js`, `web/nitw_crest_web.png`, `web/generate_verification.py`, `web/verify_all_requirements.py`, `web/test_suite_standalone.html`, `web/dataset_bundle.js`, `web/test_compiler_verification.html`.
- **Tools & Docs**: `tools/generate_dataset_curation.py`, `tools/verify_enhanced_features.py`, `generate_100_tests.py`, `docs/`, `README.md`, `.gitignore`, `.clangd`.

---

## 5. Exact Validation Commands (Run After Cleanup)

Run these from the repository root (`c:\Users\chakr\Password_Policy_Compiler\ON_PROJECT`) after cleanup to confirm all preserved subsystems build and pass:

### 5.1 Rebuild & Validate C++ Password-Policy Compiler

```powershell
# 1. Compile the C++14 password-policy compiler
g++ -std=c++14 -O2 -I src src/*.cpp -o policy_compiler.exe

# 2. Compile a policy and evaluate a candidate password non-interactively
.\policy_compiler.exe tests/policy_dsl2.txt --password "MyStr0ng!Pass#72"

# 3. Run the built-in PBL attack simulation benchmark
.\policy_compiler.exe --simulate-attacks

# 4. Build and run the C++ Bloom filter & Leetspeak integration test suite
g++ -std=c++14 -O2 -I src tests/test_security_cases.cpp src/bloom_filter.cpp src/leetspeak.cpp src/neurosymbolic.cpp src/semantic.cpp src/diagnostics.cpp src/agent_validation.cpp -o test_security_cases.exe
.\test_security_cases.exe
```

*(Note: `test_security_cases.exe` and `generated_validator.cpp` / `generated_bloom_manifest.json` produced during validation can be cleaned again afterward if keeping the working tree free of binaries.)*

### 5.2 Validate Python Resilient Pipeline

```powershell
# 1. Run Python resilient unit tests (uses isolated temp directories)
python -m unittest tests/test_resilient.py

# 2. Run the 5-scenario multi-process fault-injection benchmark (requires policy_compiler.exe)
python demo_faults.py
```

### 5.3 Validate Static Web Studio & Data Curation Consistency

```powershell
# 1. Verify structural & syntactic requirements of web/Enhanced_Compiler.html
python web/verify_all_requirements.py

# 2. Verify manual evaluation mode, diagnostics reliability & clean security layout
python tools/verify_enhanced_features.py

# 3. Regenerate verification test runner HTML (and inspect diff if desired)
python web/generate_verification.py
```
