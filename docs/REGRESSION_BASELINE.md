# Regression Baseline (Pre-Step 6.3)

Recorded prior to modifying `src/agent_semantic.cpp` to surface `SemanticAnalyzer::errors()`.

## Baseline Numbers

| Suite | Total | Passed / Matched | Failed / Mismatched | Skipped / Error | Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **C++ Smart Finder & Bloom (`tests/test_security_cases.cpp`)** | `11` | `11` | `0` | `0` | `3000` unique keys, `43133` bits, `k = 10` |
| **C++ Attack Simulation (`--simulate-attacks`)** | `28` | `28` (`TP=18, TN=10`) | `0` (`FP=0, FN=0`) | `0` | Precision `100.00%`, Recall `100.00%`, F1 `100.00%` |
| **55-Scenario Benchmark (`benchmark-scenarios.json`)** | `55` | `45` | `0` | `10` skipped (`8` codegen, `2` pwd), `0` error | `byBlockedAt`: `guard=26, lex=4, parse=2, semantic=1, none=12` |
| **Curated Suite (`tests/data/test_cases_curated.json`)** | `72` | `72` (`100%`) | `0` | `0` | Against `tests/policy_dsl2.txt` (`accepted=29, rejected=43`) |
| **Stress Suite (`tests/data/test_cases_100_stress.json`)** | `100` | `71` (`71%`) | `29` | `0` | Against `tests/policy_dsl2.txt` (`accepted=32, rejected=68`) |

## Complete List of `SemanticAnalyzer::errors()` Kinds (`src/semantic.cpp`)

1. **Invalid minimum length (`minLength <= 0`, line 48):** `"Invalid minimum length: <N>\nExpected:\npositive integer"`
2. **Invalid maximum length (`maxLength <= 0`, line 67):** `"Invalid maximum length: <N>\nExpected:\npositive integer"`
3. **Non-positive character class requirement (`require <class> <= 0`, line 112):** `"<Class> requirement must be at least 1."`
4. **Unknown character class requirement (line 140):** `"Unknown character class requirement: '<charClass>'"`
5. **Invalid pattern threshold (`forbid sequence|repeated < 2`, line 172):** `"Pattern threshold for 'forbid <patternType>' must be at least 2.\nExpected:\ninteger >= 2"`
6. **Unknown forbidden pattern target (line 194):** `"Unknown forbidden pattern target: '<patternType>'"`
7. **Length bounds conflict (`minLength > maxLength`, line 253):** `"Minimum length exceeds maximum length\nExpected:\nmaxLength >= <minLength>"` *(already mapped to `LENGTH_CONTRADICTION` in `src/agent_semantic.cpp`)*
8. **Character sum capacity overflow (`sumRequirements > maxLength`, line 275):** `"Unsatisfiable policy: Sum of required character counts (<sum>) exceeds maxLength (<max>)\nExpected:\nmaxLength >= <sum>"` *(already mapped to `CHARACTER_SUM_OVERFLOW` in `src/agent_semantic.cpp`)*
