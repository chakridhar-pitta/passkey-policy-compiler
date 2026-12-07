# Agentic AI Password Policy Compiler

<p align="center">
  <img src="docs/images/nitw_crest_official.png" alt="NIT Warangal Crest" width="150" />
</p>

<p align="center">
  <strong>A University Compiler-Design Project with 8 Autonomous AI Agents, Dual Security Gates, Static Bloom Filters, and an Interactive Web Studio</strong>
</p>

<p align="center">
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-compiler-pipeline--8-agents">Compiler Pipeline</a> •
  <a href="#-web-compiler-studio">Web Studio</a> •
  <a href="#-policy-dsl-cheatsheet">DSL Reference</a> •
  <a href="#-cli-usage--testing">CLI &amp; Testing</a> •
  <a href="#-project-structure">Project Structure</a>
</p>

---

## ⚡ Quick Start

### 1. Launch Interactive Web Studio (Zero Dependencies)
Simply double-click or open the visual compiler in any modern web browser:
```text
web/Enhanced_Compiler.html
```
- **Edit & Compile**: Write policies in DSL 2.0 with instant agentic compilation.
- **Manual Password Testing**: Enter test passwords and click **`[🔒 EVALUATE / VALIDATE]`** or press `Enter`.
- **Diagnostics & Security**: Real-time multi-stage diagnostics and a streamlined 4-card security breakdown.

### 2. Build & Run C++ Compiler (`policy_compiler.exe`)
Requires a standard C++14 (or newer) compiler (`g++` / MinGW):
```bash
# One-click build and test run (Windows)
build_and_run.bat

# Or manual compilation with g++:
g++ -std=c++14 -O2 -I src src/*.cpp -o policy_compiler.exe

# Compile policy and evaluate a candidate password:
./policy_compiler.exe tests/policy_dsl2.txt --password "P@$$w0rd123"
```

### 3. Run Automated Attack Benchmark
```bash
./policy_compiler.exe --simulate-attacks
```

---

## 🚀 Run the project

One-command local Docker deployment (builds `passkey-auth:latest` and `passkey-compiler-workspace:latest`, generates gitignored `.env.local` if missing, starts PostgreSQL + Passkey Auth + Compiler Workspace + Caddy, and waits for **4/4 healthy**):

```powershell
pwsh -File scripts/demo.ps1
# Or on Windows PowerShell 5.1:
powershell -ExecutionPolicy Bypass -File scripts/demo.ps1
```

Once healthy, open `https://app.localtest.me/register` to enroll a passkey and launch `https://app.localtest.me/compiler`. See [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) for the presenter click path and honest known gaps.

---

## 🏗️ Compiler Pipeline & 8 Agents

The compiler decomposes policy synthesis into **8 specialized autonomous agents** executing a formal **O-A-D-A-V** loop (*Observe, Analyze, Decide, Act, Verify*), safeguarded by **Dual Security Gates**:

```mermaid
flowchart LR
    In["Policy DSL Input"] --> A0["Agent 0\nInput Guard"]
    A0 --> A1["Agent 1\nLexer Agent"]
    A1 --> A2["Agent 2\nParser & AST"]
    A2 --> A3["Agent 3\nSemantic Gate #1"]
    A3 --> A4["Agent 4\nPolicy IR & DFA"]
    A4 --> A5["Agent 5\nCodegen Gate #2"]
    A5 --> A6["Agent 6\nValidation Oracle"]
    A6 --> A7["Agent 7\nSecurity Audit"]
    A7 --> Out["Hardened C++\n(generated_validator.cpp)"]
```

### Agent Roles & Security Invariants

| Agent | Stage Name | Primary Function | Security Invariant Enforced |
| :--- | :--- | :--- | :--- |
| **Agent 0** | **Policy Input Guard** | Pre-lexical boundary scan & attack shield | Blocks prompt injections & security downgrades (<64 KB input) |
| **Agent 1** | **Lexer Agent** | Tokenization & literal sanitization | Rejects suspicious tokens, escape injections, and malformed characters |
| **Agent 2** | **Syntax Parser Agent** | Recursive descent grammar & typed AST | Autonomous self-repair for typos; operator gate for ambiguities |
| **Agent 3** | **Semantic Agent** | **Security Gate #1**: Satisfiability theorem | Proves policy satisfiability; blocks impossible bounds ($min > max$) |
| **Agent 4** | **Policy IR & DFA Agent** | Optimization & automata minimization | Hopcroft DFA state minimization with 100% semantic invariance |
| **Agent 5** | **Secure Codegen Agent** | **Security Gate #2**: Target C++ synthesizer | 6-point static code audit (bounded buffer, memory scrubbing, no plaintext leaks) |
| **Agent 6** | **Validation Oracle** | Boundary value & partition test generator | Synthesizes equivalence partitions and verifies conformance (14/14 tests) |
| **Agent 7** | **Security Audit Agent** | Neuro-symbolic threat profiler | Shannon entropy scoring, Leetspeak normalization, and dictionary matching |

---

## 🖥️ Web Compiler Studio

The standalone static prototype at [web/Enhanced_Compiler.html](web/Enhanced_Compiler.html) (legacy dialect, not served; see the Next.js workspace `/compiler` for DSL 2.0) demonstrates client-side exploration:

### 1. Password Validation Lab (Manual Evaluation Mode)
- **Manual Mode Decoupled from Keystrokes**: Typing candidate passwords updates character counters and sets a clear `MANUAL EVALUATION READY` state without triggering unwanted auto-evaluations.
- **Explicit Verification**: Clicking **`[🔒 EVALUATE / VALIDATE]`** or pressing `Enter` tests all 7 policy rules, validates against the Bloom filter, and outputs score and verdict banners.

### 2. Compiler Diagnostics (Simple, Enhanced & Reliable)
- **Captures Every Stage**: Logs lexical errors, syntax errors, semantic contradictions, attack guard alerts, and system exceptions into a unified diagnostics store.
- **Clean Health Report**: When 0 errors exist, presents an **Enhanced Compiler Health Card** certifying all 8 stages and security invariants.
- **Diagnostic Filters**: Instant toolbar pills for `All (N)`, `Errors (E)`, `Warnings (W)`, and `Info & Verified (I)` with code snippets and copy buttons.

### 3. Security Analysis (Clean 4-Card Vector Grid)
Streamlined, uncluttered security metrics:
- **Character Breakdown**: Count of Uppercase, Lowercase, Digits, Special characters, and Spaces.
- **Pattern Analysis**: Clear status tags for Sequential runs, Repeated characters, Substrings, and Keyboard walks.
- **Dictionary Match**: Pass/Fail confirmation against curated breach and dictionary lists.
- **Entropy Metrics**: Precise Shannon entropy in bits ($H = L \cdot \log_2 N$) with tier ranking (`VERY STRONG`, `STRONG`, `MODERATE`, `WEAK`).

### 4. Smart Blocklist & Static Bloom Filter
- **Kirsch-Mitzenmacher Double Hashing**: Combines 64-bit FNV-1a and MurmurMix across 10 hash iterations ($k=10$).
- **3,000 Canonical Weak Passwords**: Curated weak password corpus with Leetspeak variant normalization (`@` $\rightarrow$ `a`, `$` $\rightarrow$ `s`, `0` $\rightarrow$ `o`) and zero false dismissals.

### 5. Automata DFA & AST/IR Visualizer
- **Vector DFA Graph**: Interactive SVG state machine rendering transitions ($q_0$, $q_{scan}$, $q_{acc}$, $q_{trap}$) matching candidate traversals.
- **Hopcroft Minimization**: Inspect raw NFA, subset-constructed DFA, and minimized states.

---

## 📝 Policy DSL Cheatsheet

The compiler accepts Policy DSL statements specifying length, character classes, forbidden patterns, and dictionary constraints:

```text
# Enterprise Security Baseline Policy (DSL 2.0)
minLength 14
maxLength 64

require uppercase 2
require lowercase 4
require digit 2
require special 2

forbid spaces
forbid sequence 3
forbid repeated 2

blacklist "password"
blacklist "admin"
blacklist "root"
blacklist "qwerty"
blacklist "letmein"
```

### Supported Directives

| Directive | Example | Description |
| :--- | :--- | :--- |
| `minLength <N>` | `minLength 12` | Minimum password length requirement |
| `maxLength <N>` | `maxLength 64` | Maximum allowable password length |
| `require <class> <N>` | `require special 2` | Minimum count for `uppercase`, `lowercase`, `digit`, `special` |
| `forbid spaces` | `forbid spaces` | Disallows whitespace within candidate passwords |
| `forbid sequence <N>` | `forbid sequence 3` | Flags alphabetical or numeric sequences of length $\ge N$ (e.g. `abc`, `123`) |
| `forbid repeated <N>` | `forbid repeated 2` | Flags repeated consecutive characters of length $\ge N$ (e.g. `aa`) |
| `blacklist "<word>"` | `blacklist "admin"` | Explicit dictionary blacklist with Leetspeak screening |
| `strength minimum <tier>` | `strength minimum strong` | Minimum strength tier (`weak`, `medium`, `strong`, `verystrong`) |

> **Legacy Dialect Retirement Note:** The native C++ DSL 2.0 pipeline (`/compiler/api/pipeline/*`) is the single compile path. Bloom blocklist is always on; `strength minimum <tier>` replaces entropy bits; `forbid repeated N` replaces `ban_repeats` (and `forbid_dictionary`, `min_entropy`, `ban_repeats`, and `require_* = false` are not accepted).

---

## 💻 CLI Usage & Testing

### C++ Compiler CLI

```bash
# 1. Compile policy to standalone validator (emits generated_validator.cpp)
./policy_compiler.exe tests/policy_dsl2.txt

# 2. Evaluate password non-interactively
./policy_compiler.exe tests/policy_dsl2.txt --password "MyStr0ng!Pass#72"

# 3. Run built-in 28-scenario attack simulation
./policy_compiler.exe --simulate-attacks

# 4. Print full O-A-D-A-V agent telemetry trail
./policy_compiler.exe tests/policy_dsl2.txt --telemetry
```

### Zero-Trust Resilient Orchestration Engine (Python)

```bash
# Initialize SQLite WAL durable ledger & cryptographic role keys
python cli.py init

# Submit policy through multi-gate consensus (Gate-A, Gate-B, Gate-P)
python cli.py submit tests/policy_dsl2.txt

# Run automated 5-scenario fault-injection benchmark
python demo_faults.py

# Run resilient pipeline unit tests
python -m unittest tests/test_resilient.py
```

### Verification & QA Test Suites

```bash
# Verify UI requirements, SVG DFA state machine, and structural invariants
python web/verify_all_requirements.py

# Verify manual evaluation mode, diagnostics reliability, and clean security layout
python tools/verify_enhanced_features.py

# Regenerate standalone verification test HTML
python web/generate_verification.py
```

### Protected Docker Stack (`compiler-workspace` Operations)

```powershell
# One-command build, compose startup, and 4/4 health wait:
pwsh -File scripts/demo.ps1

# Run full-stack Playwright E2E with virtual WebAuthn authenticator (requires healthy stack):
pnpm --dir apps/compiler-workspace run test:e2e:fullstack
```

```bash
# Promote a registered passkey user (by handle/email) to the compiler 'admin' role:
node scripts/promote-admin.mjs --docker user@example.com
# Or with an explicit DATABASE_URL on the host:
DATABASE_URL="postgresql://..." node scripts/promote-admin.mjs user@example.com

# Purge expired rate-limit buckets, artifacts, policies, and temp dirs inside the container:
docker compose -f docker-compose.local.yml --env-file .env.local exec -T compiler-workspace node src/db/cleanup.mjs
```

---

## 📁 Project Structure

```text
├── src/                          # C++20 compiler implementation
│   ├── main.cpp                  # CLI entry point, stage dispatch & evaluation loop
│   ├── agentic_orchestrator.*    # Coordinator managing 8 AI compiler agents & telemetry
│   ├── agent_*.cpp/.h            # Specialized compiler stage agent implementations
│   ├── automata.*                # Regex to NFA / DFA / Hopcroft minimized DFA engine
│   ├── bloom_filter.*            # Static Bloom filter builder & double hashing
│   ├── leetspeak.*               # ASCII substitution normalizer
│   ├── neurosymbolic.*           # Multi-factor evaluator & Shannon entropy model
│   └── ast.h, ir.h, token.h      # Compiler IR and typed AST representations
├── resilient/                    # Zero-trust distributed job orchestration
│   ├── coordinator.py            # Multi-gate intake consensus & job dispatch
│   ├── ledger.py                 # SQLite WAL durable ledger & SHA-256 event hash chain
│   ├── envelope.py               # HMAC-SHA256 signing & cryptographic verification
│   ├── worker.py                 # Isolated role-based stage worker execution engine
│   └── broker.py                 # Deterministic broker with atomic leases & watchdog
├── web/                          # Visual Web Compiler Studio & test suites
│   ├── Enhanced_Compiler.html    # Interactive single-page visual compiler
│   ├── test_compiler_verification.html # Verification test report runner
│   ├── test_suite_standalone.html# Client-side validation test suite
│   ├── dataset_bundle.js         # Embedded 3,000 weak password dataset
│   ├── verify_all_requirements.py# Structural & syntactic verification suite
│   └── generate_verification.py  # Verification suite HTML synchronizer
├── tests/                        # Policies, attack vectors & integration tests
│   ├── policy_dsl2.txt           # Enterprise baseline policy DSL
│   ├── test_*.txt                # Threat vectors, edge cases & standards
│   └── test_resilient.py         # Unit tests for ledger, envelopes & consensus
├── data/                         # Weak password corpuses & dictionary lists
│   └── datasets/                 # 7 curated weak pattern files (3,000 unique keys)
├── tools/                        # Verification & curation scripts
│   ├── verify_enhanced_features.py # Automated feature regression suite
│   └── generate_dataset_curation.py# Dataset curator & deduplicator
├── build_and_run.bat             # One-click Windows build script
├── cli.py / cli.bat              # Unified CLI for resilient orchestration
├── demo_faults.py                # 5-scenario automated fault-injection benchmark
└── README.md                     # Project documentation
```

---

## 🔒 Security Architecture Note

The compiler produces hardened standalone validators conforming to NIST SP 800-63B and OWASP ASVS guidelines:
- **Bounded Input Defense**: Limits candidate inputs to 4,096 bytes to neutralize buffer exhaustion and ReDoS vectors.
- **Volatile Memory Scrubbing**: Sensitive password memory is scrubbed via volatile pointers immediately after validation.
- **Zero Plaintext Logging**: Plaintext password strings are never exposed in exception traces, error logs, or stdout.
