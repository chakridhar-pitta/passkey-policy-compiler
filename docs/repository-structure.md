# Repository Structure

This document describes the cleaned and organized layout of `ON_PROJECT` after removing disposable generated artifacts and caches per [project-audit.md](project-audit.md).

---

## Directory Layout

```text
ON_PROJECT/
├── .clangd                         # Clangd MinGW target and system include flags
├── .gitignore                      # Ignore rules for C++, Python, Node, .env/secrets, DBs, uploads, coverage, builds
├── .vscode/                        # Local VS Code editor configuration (gitignored)
│   ├── c_cpp_properties.json
│   └── settings.json
├── README.md                       # Main project documentation
├── build_and_run.bat               # Windows build-and-run script for policy_compiler.exe
├── cli.bat                         # Windows wrapper invoking cli.py
├── cli.py                          # CLI entry point for the Python resilient pipeline
├── demo_faults.py                  # 5-scenario multi-process fault-injection benchmark
├── generate_100_tests.py           # Script generating test_cases_100.json
├── test_cases_100.json             # 100 generated password policy test cases
│
├── src/                            # C++14 8-agent password-policy compiler
│   ├── main.cpp                    # CLI entry point, --stage dispatcher & interactive evaluation lab
│   ├── agentic_orchestrator.{h,cpp}# 8-agent (O-A-D-A-V) orchestrator & telemetry collector
│   ├── agent_types.h               # Shared agent telemetry & report types
│   ├── agent_attack_detector.{h,cpp}# Agent 0: Pre-lexical policy security guard & attack shield
│   ├── agent_lexer.{h,cpp}         # Agent 1: Lexical agent
│   ├── agent_parser.{h,cpp}        # Agent 2: Syntax parser agent & ambiguity repair
│   ├── agent_semantic.{h,cpp}      # Agent 3: Security Gate #1 (semantic & satisfiability checks)
│   ├── agent_policy_ir.{h,cpp}     # Agent 4: Policy IR & Hopcroft DFA optimization
│   ├── agent_codegen.{h,cpp}       # Agent 5: Security Gate #2 (hardened C++ & Bloom filter codegen)
│   ├── agent_validation.{h,cpp}    # Agent 6: Validation oracle & conformance suite
│   ├── agent_security_audit.{h,cpp}# Agent 7: Neuro-symbolic & dictionary/Leetspeak audit
│   ├── automata.{h,cpp}            # Regex-to-NFA/DFA & Hopcroft minimization engine
│   ├── bloom_filter.{h,cpp}        # 64-bit FNV-1a + MurmurMix static Bloom filter builder
│   ├── leetspeak.{h,cpp}           # ASCII Leetspeak substitution normalizer
│   ├── neurosymbolic.{h,cpp}       # Shannon entropy & multi-factor security scoring
│   ├── lexer.{h,cpp}, token.h      # Core lexer & token definitions
│   ├── parser.{h,cpp}, ast.h       # Core parser & typed AST nodes
│   ├── semantic.{h,cpp}            # Core semantic analyzer & PolicyConstraints
│   ├── diagnostics.{h,cpp}         # Compiler diagnostic formatting
│   ├── ir.{h,cpp}, ir_analyzer.{h,cpp}# Policy IR & static policy analyzer
│   └── codegen.{h,cpp}             # Compatibility wrapper delegating to CodegenAgent
│
├── resilient/                      # Zero-trust Python orchestration pipeline
│   ├── README.md                   # Resilient architecture & fault-tolerance documentation
│   ├── __init__.py
│   ├── coordinator.py              # Agent 0 intake coordinator (no approval power)
│   ├── gates.py                    # Multi-gate consensus (Gate-A, Gate-B allowlist, Gate-P)
│   ├── ledger.py                   # SQLite WAL ledger & SHA-256 append-only event hash chain
│   ├── envelope.py                 # HMAC-SHA256 role key management & signed task/result envelopes
│   ├── broker.py                   # Deterministic broker (atomic leases, watchdog, transitions)
│   ├── worker.py                   # Isolated role-scoped stage worker invoking policy_compiler
│   └── releaser.py                 # Provenance-checked release packager & offline verifier
│
├── data/                           # Password blocklist & dictionary datasets
│   ├── dictionary.txt              # Configurable dictionary wordlist
│   ├── breach_corpus.txt           # Consolidated 3,000-entry deduplicated weak-password corpus
│   └── datasets/                   # 7 curated weak-pattern category files + manifest
│       ├── dataset_manifest.json
│       ├── admin_patterns.txt
│       ├── common_passwords.txt
│       ├── dictionary_patterns.txt
│       ├── keyboard_patterns.txt
│       ├── numeric_patterns.txt
│       ├── other_weak_patterns.txt
│       └── word_number_patterns.txt
│
├── tests/                          # Policy DSL fixtures & integration test suites
│   ├── policy.txt
│   ├── policy_dsl2.txt
│   ├── test.txt
│   ├── test_ambiguous.txt
│   ├── test_attack_prompt_injection.txt
│   ├── test_contradiction.txt
│   ├── test_fintech_banking.txt
│   ├── test_hipaa_healthcare.txt
│   ├── test_lexer_invalid.txt
│   ├── test_nist_sp800_63b.txt
│   ├── test_optimization.txt
│   ├── test_pci_dss_v4.txt
│   ├── test_practical_edge_cases.txt
│   ├── test_syntax_repair.txt
│   ├── test_security_cases.cpp     # C++ Bloom filter & Leetspeak integration test suite
│   └── test_resilient.py           # Python unit tests for ledger, gates, envelopes & release
│
├── tools/                          # Dataset curation & web verification scripts
│   ├── generate_dataset_curation.py# Regenerates data/datasets/*, data/breach_corpus.txt & web/dataset_bundle.js
│   └── verify_enhanced_features.py # Verifies manual mode, diagnostics & security layout in Enhanced_Compiler.html
│
├── web/                            # Static client-side HTML compiler studio (no auth backend)
│   ├── Enhanced_Compiler.html      # Interactive single-page visual compiler & password lab
│   ├── benchmark_scenarios.js      # 55 sanitized security/resilience benchmark vectors
│   ├── nitw_crest_web.png          # Web-sized NIT Warangal crest asset
│   ├── dataset_bundle.js           # Offline JS weak-password dataset bundle
│   ├── test_suite_standalone.html  # Standalone client-side Bloom filter & blocklist test page
│   ├── test_compiler_verification.html # Generated verification runner HTML
│   ├── generate_verification.py    # Regenerates test_compiler_verification.html from Enhanced_Compiler.html
│   └── verify_all_requirements.py  # Structural & syntactic check script for Enhanced_Compiler.html
│
├── docs/                           # Audit, structure & visual documentation
│   ├── project-audit.md            # Repository audit & cleanup plan
│   ├── repository-structure.md     # This document
│   └── images/                     # Architecture diagrams, crest & studio screenshots
│       ├── Architectural Pipeline.png
│       ├── Architecture Diagram.png
│       ├── Existing_and_Proposed_Architecture.png
│       ├── Module Interaction Flow.png
│       ├── nitw_crest_official.png
│       └── screenshots/            # 7 UI screenshots
│
└── apps/                           # [RESERVED FOR FUTURE ISOLATED APPLICATIONS]
    └── passkey-auth/               # Planned isolated WebAuthn/FIDO2 passkey-auth app (not yet created)
```

---

## Removed Disposable Artifacts & Ignored Paths

The following disposable generated artifacts and caches were removed during cleanup and remain excluded via [.gitignore](../.gitignore):

- **Removed from workspace:** `.cache/`, `resilient/__pycache__/`, `policy_compiler.exe`, `generated_validator.cpp`, `generated_bloom_manifest.json`, `compile_commands.json`.
- **Ignored if generated at runtime:** `*.env`, `*.env.*` (except `!.env.example`), `*.key`, `*.pem`, `keys/`, `node_modules/`, `dist/`, `build/`, `bin/`, `obj/`, `*.exe`, `*.o`, `*.obj`, `__pycache__/`, `*.py[cod]`, `.venv/`, `*.db`, `*.db-wal`, `*.db-shm`, `*.sqlite*`, `uploads/`, `release/`, `resilient_workspace/`, `demo_workspace/`, `coverage/`, `test-results/`, `playwright-report/`.
