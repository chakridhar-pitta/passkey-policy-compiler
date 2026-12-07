import sys, re

with open('web/Enhanced_Compiler.html', 'r', encoding='utf-8') as f:
    html = f.read()

checks_passed = 0
total_checks = 0

def check(condition, desc):
    global checks_passed, total_checks
    total_checks += 1
    if condition:
        print(f"✓ Check {total_checks} PASSED: {desc}")
        checks_passed += 1
    else:
        print(f"✗ Check {total_checks} FAILED: {desc}")
        sys.exit(1)

print("--- 1. MANUAL EVALUATION IN PASSWORD VALIDATION LAB ---")
check('id="badgeValidationMode"' in html, "Manual mode badge present in Validation Lab")
check('MANUAL EVALUATION' in html, "MANUAL EVALUATION text visible in UI")
check('setManualEvaluationPending(val)' in html, "Input listener triggers manual pending state")

input_listener_code = html.split('passwordInput.addEventListener')[1].split('});')[0]
check('evaluateCurrentPassword(false)' not in input_listener_code, "Input listener does NOT auto-evaluate")

fill_code = html.split('function fillTestPassword')[1].split('function generateCompliantPassword')[0]
check('setManualEvaluationPending(val)' in fill_code, "fillTestPassword does NOT auto-evaluate")
check('evaluateCurrentPassword(false)' not in fill_code, "fillTestPassword has no auto-evaluate")

gen_code = html.split('function generateCompliantPassword')[1].split('function switchDockTab')[0]
check('setManualEvaluationPending(pw)' in gen_code, "generateCompliantPassword does NOT auto-evaluate")
check('evaluateCurrentPassword(false)' not in gen_code, "generateCompliantPassword has no auto-evaluate")

# Check compilation end does not auto-evaluate
compile_finish_section = html.split('finishCompilation(true')[1].split('} catch')[0]
check('evaluateCurrentPassword(false)' not in compile_finish_section, "Compilation completion does NOT auto-evaluate candidate")
check('setManualEvaluationPending' in compile_finish_section, "Compilation completion sets manual evaluation pending")

print("\n--- 2. DIAGNOSTICS ENHANCEMENTS & WORK EVERYTIME ---")
check('id="diagFilterAll"' in html and 'id="diagFilterError"' in html and 'id="diagFilterWarning"' in html and 'id="diagFilterInfo"' in html, "Diagnostic filter pills (All, Error, Warning, Info) present")
check('id="diagCountAll"' in html and 'id="diagCountError"' in html, "Diagnostic filter count badges present")
check('id="diagnosticsList"' in html, "diagnosticsList container present")
check('id="badgeDiagCount"' in html, "badgeDiagCount tab badge present")
check('copyDiagnosticsText()' in html, "copyDiagnosticsText function and button present")

switch_diag = html.split("tabId === 'diagnostics'")[1].split("}")[0]
check("renderDiagnosticsList()" in switch_diag, "Switching to Diagnostics tab always calls renderDiagnosticsList()")

finish_code = html.split("function finishCompilation")[1].split("if (compiledTokens)")[0]
check("renderDiagnosticsList()" in finish_code, "finishCompilation always calls renderDiagnosticsList on both success and failure")

# Check error captures in compiler stages
check("category: 'LEXICAL'" in html, "Lexical errors captured in diagnosticsStore")
check("category: 'SYNTAX'" in html, "Parser syntax errors captured in diagnosticsStore")
check("category: 'SEMANTIC'" in html, "Semantic errors/warnings captured in diagnosticsStore")
check("category: 'COMPILER_EXCEPTION'" in html, "Compiler runtime exceptions captured in diagnosticsStore")

print("\n--- 3. CLEAN & SIMPLE SECURITY ANALYSIS ---")
# Verify unnecessary clutter is removed
check('id="secExecHeader"' not in html, "Unnecessary executive header banner removed")
check('id="secRecommendationsList"' not in html, "Unnecessary recommendations list removed")
check('id="secDistribBar"' not in html, "Unnecessary distribution bar removed")
check('id="secEntropyMeterFill"' not in html, "Unnecessary meter tracks removed")

# Verify essential clean 4 cards are preserved
check('id="secTotalChars"' in html, "secTotalChars preserved")
check('id="secCharPills"' in html, "secCharPills preserved")
check('id="secPatternPills"' in html, "secPatternPills preserved")
check('id="secDictStatus"' in html, "secDictStatus preserved")
check('id="secEntropyText"' in html, "secEntropyText preserved")

switch_sec = html.split("tabId === 'security'")[1].split("}")[0]
check("renderSecurityAnalysisPanel()" in switch_sec, "Switching to Security tab calls renderSecurityAnalysisPanel()")

print(f"\n==========================================")
print(f"ALL {checks_passed}/{total_checks} CHECKS PASSED SUCCESSFULLY!")
print(f"==========================================")
