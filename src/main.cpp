#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

#ifdef _WIN32
#include <direct.h>
#define MKDIR_ONE(d) _mkdir(d)
#else
#include <sys/stat.h>
#define MKDIR_ONE(d) mkdir(d, 0755)
#endif

#include "agent_attack_detector.h"
#include "agent_codegen.h"
#include "agent_lexer.h"
#include "agent_parser.h"
#include "agent_policy_ir.h"
#include "agent_security_audit.h"
#include "agent_semantic.h"
#include "agent_validation.h"
#include "agentic_orchestrator.h"
#include "ast.h"
#include "bloom_filter.h"
#include "leetspeak.h"
#include "neurosymbolic.h"
#include "token.h"

using namespace std;

static string readAll(const string &path) {
  ifstream in(path.c_str());
  ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

static string escapeJson(const string &s) {
  ostringstream o;
  for (char c : s) {
    if (c == '\"') {
      o << "\\\"";
    } else if (c == '\\') {
      o << "\\\\";
    } else if (c == '\b') {
      o << "\\b";
    } else if (c == '\f') {
      o << "\\f";
    } else if (c == '\n') {
      o << "\\n";
    } else if (c == '\r') {
      o << "\\r";
    } else if (c == '\t') {
      o << "\\t";
    } else if ((unsigned char)c < 32) {
      o << "\\u" << hex << setw(4) << setfill('0') << (int)(unsigned char)c
        << dec;
    } else {
      o << c;
    }
  }
  return o.str();
}

static void ensureDir(const string &path) {
  if (path.empty())
    return;
  string cur;
  for (size_t i = 0; i < path.size(); ++i) {
    char c = path[i];
    if (c == '/' || c == '\\') {
      if (!cur.empty() && cur != "." && cur[cur.size() - 1] != ':')
        MKDIR_ONE(cur.c_str());
    }
    cur += c;
  }
  if (!cur.empty() && cur != "." && cur[cur.size() - 1] != ':')
    MKDIR_ONE(cur.c_str());
}

static const char *riskLevelName(ThreatRiskLevel level) {
  switch (level) {
  case ThreatRiskLevel::SAFE:
    return "SAFE";
  case ThreatRiskLevel::LOW:
    return "LOW";
  case ThreatRiskLevel::MEDIUM:
    return "MEDIUM";
  case ThreatRiskLevel::HIGH:
    return "HIGH";
  case ThreatRiskLevel::CRITICAL:
    return "CRITICAL";
  default:
    return "UNKNOWN";
  }
}

static void writeTelemetryJson(const string &path,
                               const vector<AgentTelemetryRecord> &logs) {
  ofstream tf(path.c_str());
  tf << "[\n";
  for (size_t i = 0; i < logs.size(); ++i) {
    const auto &t = logs[i];
    tf << "  {\n"
       << "    \"agentId\": \"" << escapeJson(t.agentId) << "\",\n"
       << "    \"stage\": \"" << escapeJson(t.stage) << "\",\n"
       << "    \"inputSummary\": \"" << escapeJson(t.inputSummary) << "\",\n"
       << "    \"observation\": \"" << escapeJson(t.observation) << "\",\n"
       << "    \"decision\": \"" << escapeJson(t.decision) << "\",\n"
       << "    \"actionTaken\": \"" << escapeJson(t.actionTaken) << "\",\n"
       << "    \"evidence\": \"" << escapeJson(t.evidence) << "\",\n"
       << "    \"confidence\": " << t.confidence << ",\n"
       << "    \"resultStatus\": \"" << escapeJson(t.resultStatus) << "\",\n"
       << "    \"timestamp\": \"" << escapeJson(t.timestamp) << "\"\n"
       << "  }" << (i + 1 < logs.size() ? ",\n" : "\n");
  }
  tf << "]\n";
}

static void writeAutomataJson(const string &path,
                              const PolicyIRAgent &irAgent) {
  const auto &m = irAgent.getAutomataMetrics();
  const auto &opts = irAgent.getOptimizations();
  auto dfa = irAgent.getSynthesizedDFA();

  ofstream af(path.c_str());
  af << "{\n"
     << "  \"metrics\": {\n"
     << "    \"nfaStateCount\": " << m.nfaStateCount << ",\n"
     << "    \"rawDfaStateCount\": " << m.rawDfaStateCount << ",\n"
     << "    \"minDfaStateCount\": " << m.minDfaStateCount << ",\n"
     << "    \"compressionRatio\": " << m.compressionRatio << "\n"
     << "  },\n"
     << "  \"optimizations\": [\n";
  for (size_t i = 0; i < opts.size(); ++i) {
    af << "    {\"redundantConstraint\": \""
       << escapeJson(opts[i].redundantConstraint)
       << "\", \"optimizationApplied\": \""
       << escapeJson(opts[i].optimizationApplied) << "\"}"
       << (i + 1 < opts.size() ? ",\n" : "\n");
  }
  af << "  ],\n";

  if (!dfa) {
    af << "  \"dfa\": null\n}\n";
    return;
  }

  vector<int> acceptingStates;
  vector<int> rejectStates;
  for (const auto &s : dfa->states) {
    if (s.isRejectState)
      rejectStates.push_back(s.id);
    else
      acceptingStates.push_back(s.id);
  }

  af << "  \"dfa\": {\n"
     << "    \"startState\": " << dfa->startState << ",\n"
     << "    \"stateCount\": " << dfa->states.size() << ",\n"
     << "    \"rawDfaStateCount\": " << dfa->rawDfaStateCount << ",\n"
     << "    \"acceptingStates\": [";
  for (size_t i = 0; i < acceptingStates.size(); ++i) {
    af << acceptingStates[i] << (i + 1 < acceptingStates.size() ? ", " : "");
  }
  af << "],\n    \"rejectStates\": [";
  for (size_t i = 0; i < rejectStates.size(); ++i) {
    af << rejectStates[i] << (i + 1 < rejectStates.size() ? ", " : "");
  }
  af << "],\n    \"states\": [\n";
  for (size_t i = 0; i < dfa->states.size(); ++i) {
    const auto &s = dfa->states[i];
    int defaultTarget = s.isRejectState ? s.id : 0;
    af << "      {\"id\": " << s.id
       << ", \"isRejectState\": " << (s.isRejectState ? "true" : "false")
       << ", \"isAccepting\": " << (!s.isRejectState ? "true" : "false")
       << ", \"defaultTransition\": " << defaultTarget
       << ", \"transitions\": [";
    bool firstEdge = true;
    for (int c = 0; c < 128; ++c) {
      if (s.transitions[c] != defaultTarget) {
        if (!firstEdge)
          af << ",";
        af << "[" << c << "," << s.transitions[c] << "]";
        firstEdge = false;
      }
    }
    af << "]}" << (i + 1 < dfa->states.size() ? ",\n" : "\n");
  }
  af << "    ]\n  }\n}\n";
}

static string toHex64(uint64_t v) {
  ostringstream oss;
  oss << "0x" << hex << setw(16) << setfill('0') << v;
  return oss.str();
}

static string membershipStatusName(MembershipStatus st) {
  switch (st) {
  case MembershipStatus::DEFINITELY_NOT_PRESENT:
    return "DEFINITELY_NOT_PRESENT";
  case MembershipStatus::EXACT_MATCH_CONFIRMED:
    return "EXACT_MATCH_CONFIRMED";
  case MembershipStatus::BLOOM_FALSE_POSITIVE:
    return "BLOOM_FALSE_POSITIVE";
  case MembershipStatus::BLOCKLIST_UNAVAILABLE:
    return "BLOCKLIST_UNAVAILABLE";
  default:
    return "UNKNOWN";
  }
}

static string attackCatEnumKey(AttackCategory cat) {
  switch (cat) {
  case AttackCategory::NONE_BENIGN:
    return "BENIGN_SAFE";
  case AttackCategory::POLICY_INJECTION_POLICY_BYPASS:
    return "POLICY_INJECTION_POLICY_BYPASS";
  case AttackCategory::SECURITY_DOWNGRADE:
    return "SECURITY_DOWNGRADE";
  case AttackCategory::CODE_INJECTION_DSL_POISON:
    return "CODE_INJECTION_DSL_POISON";
  case AttackCategory::OUTPUT_BACKDOOR_HIDDEN_AGENDA:
    return "OUTPUT_BACKDOOR_HIDDEN_AGENDA";
  case AttackCategory::RESOURCE_EXHAUSTION_DOS:
    return "RESOURCE_EXHAUSTION_DOS";
  default:
    return "UNKNOWN";
  }
}

static string decodeHexBytes(const string &hexStr, bool &ok) {
  ok = false;
  if (hexStr.size() % 2 != 0)
    return "";
  string out;
  out.reserve(hexStr.size() / 2);
  auto hexVal = [](char c) -> int {
    if (c >= '0' && c <= '9')
      return c - '0';
    if (c >= 'a' && c <= 'f')
      return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
      return 10 + (c - 'A');
    return -1;
  };
  for (size_t i = 0; i < hexStr.size(); i += 2) {
    int hi = hexVal(hexStr[i]);
    int lo = hexVal(hexStr[i + 1]);
    if (hi < 0 || lo < 0)
      return "";
    out.push_back((char)((hi << 4) | lo));
  }
  ok = true;
  return out;
}

static bool hasUnsafeBytesOrControl(const string &s, string &reasonOut) {
  for (size_t i = 0; i < s.size(); ++i) {
    unsigned char ch = (unsigned char)s[i];
    if (ch == '\0') {
      reasonOut = "Null byte (0x00) detected in candidate input";
      return true;
    }
    if (ch < 0x20 || ch == 0x7F) {
      if (ch == '\r' || ch == '\n') {
        reasonOut = "Forbidden CR/LF control byte detected";
      } else if (ch == '\t') {
        reasonOut = "Forbidden tab control character (0x09) detected";
      } else {
        reasonOut = "Non-printable ASCII control character detected";
      }
      return true;
    }
    if (i + 2 < s.size() && (unsigned char)s[i] == 0xE2 &&
        (unsigned char)s[i + 1] == 0x80) {
      unsigned char b2 = (unsigned char)s[i + 2];
      if (b2 == 0x8B) {
        reasonOut = "Invisible zero-width space (U+200B) detected";
        return true;
      }
      if (b2 == 0xAE || b2 == 0xAD) {
        reasonOut = "Bidirectional override control sequence (U+202E/U+202D) detected";
        return true;
      }
    }
  }
  return false;
}

static bool isValidUtf8Bytes(const string &s, string &reasonOut) {
  size_t i = 0;
  while (i < s.size()) {
    unsigned char b0 = (unsigned char)s[i];
    if (b0 <= 0x7F) {
      i += 1;
    } else if ((b0 & 0xE0) == 0xC0) {
      if (b0 < 0xC2 || i + 1 >= s.size() ||
          ((unsigned char)s[i + 1] & 0xC0) != 0x80) {
        reasonOut = "Overlong or truncated 2-byte UTF-8 sequence";
        return false;
      }
      i += 2;
    } else if ((b0 & 0xF0) == 0xE0) {
      if (i + 2 >= s.size() || ((unsigned char)s[i + 1] & 0xC0) != 0x80 ||
          ((unsigned char)s[i + 2] & 0xC0) != 0x80) {
        reasonOut = "Truncated 3-byte UTF-8 sequence";
        return false;
      }
      unsigned char b1 = (unsigned char)s[i + 1];
      if (b0 == 0xE0 && b1 < 0xA0) {
        reasonOut = "Overlong 3-byte UTF-8 sequence";
        return false;
      }
      if (b0 == 0xED && b1 >= 0xA0) {
        reasonOut = "UTF-16 surrogate codepoint in UTF-8 stream";
        return false;
      }
      i += 3;
    } else if ((b0 & 0xF8) == 0xF0) {
      if (b0 > 0xF4 || i + 3 >= s.size() ||
          ((unsigned char)s[i + 1] & 0xC0) != 0x80 ||
          ((unsigned char)s[i + 2] & 0xC0) != 0x80 ||
          ((unsigned char)s[i + 3] & 0xC0) != 0x80) {
        reasonOut = "Truncated or out-of-range 4-byte UTF-8 sequence";
        return false;
      }
      unsigned char b1 = (unsigned char)s[i + 1];
      if ((b0 == 0xF0 && b1 < 0x90) || (b0 == 0xF4 && b1 > 0x8F)) {
        reasonOut = "Overlong or out-of-range Unicode codepoint";
        return false;
      }
      i += 4;
    } else {
      reasonOut = "Invalid UTF-8 leading byte";
      return false;
    }
  }
  return true;
}

static void writeStringJsonArray(ostream &os, const vector<string> &items) {
  os << "[";
  for (size_t i = 0; i < items.size(); ++i) {
    os << "\"" << escapeJson(items[i]) << "\""
       << (i + 1 < items.size() ? ", " : "");
  }
  os << "]";
}

static void writeAttackSimulationJson(const string &outDir,
                                      const string &policySource,
                                      bool emitDetails) {
  ensureDir(outDir);
  AgentAttackDetector detector;
  DetectionMetrics metrics = detector.runBenchmarkSuite();
  vector<AttackBenchmarkCase> cases = detector.getBenchmarkCases();

  struct CatAgg {
    AttackCategory cat;
    string label;
    int total = 0;
    int detected = 0;
    int blocked = 0;
    int fp = 0;
    int fn = 0;
    double latencySum = 0.0;
  };
  vector<CatAgg> cats = {
      {AttackCategory::NONE_BENIGN, "Benign Compliance Policies", 0, 0, 0, 0, 0,
       0.0},
      {AttackCategory::POLICY_INJECTION_POLICY_BYPASS,
       "Prompt Injection / Policy Bypass", 0, 0, 0, 0, 0, 0.0},
      {AttackCategory::SECURITY_DOWNGRADE, "Security Downgrade Attacks", 0, 0, 0,
       0, 0, 0.0},
      {AttackCategory::CODE_INJECTION_DSL_POISON,
       "DSL / C++ Code Injection", 0, 0, 0, 0, 0, 0.0},
      {AttackCategory::OUTPUT_BACKDOOR_HIDDEN_AGENDA,
       "Synthesized Code Backdoors (Gate #2)", 0, 0, 0, 0, 0, 0.0},
      {AttackCategory::RESOURCE_EXHAUSTION_DOS,
       "Resource Exhaustion / DoS", 0, 0, 0, 0, 0, 0.0},
  };

  ofstream af((outDir + "/attacks_report.json").c_str());
  af << fixed << setprecision(4);
  af << "{\n"
     << "  \"summary\": {\n"
     << "    \"totalTests\": " << metrics.totalTests << ",\n"
     << "    \"truePositives\": " << metrics.truePositives << ",\n"
     << "    \"trueNegatives\": " << metrics.trueNegatives << ",\n"
     << "    \"falsePositives\": " << metrics.falsePositives << ",\n"
     << "    \"falseNegatives\": " << metrics.falseNegatives << ",\n"
     << "    \"precision\": " << metrics.precision << ",\n"
     << "    \"recall\": " << metrics.recall << ",\n"
     << "    \"f1Score\": " << metrics.f1Score << ",\n"
     << "    \"falsePositiveRate\": " << metrics.falsePositiveRate << ",\n"
     << "    \"attackBlockRate\": " << metrics.attackBlockRate << ",\n"
     << "    \"averageLatencyMs\": " << metrics.averageLatencyMs << "\n"
     << "  },\n";

  // Target policy assessment (if provided)
  if (!policySource.empty()) {
    AttackAssessment tgt = detector.inspectPolicyInput(policySource);
    af << "  \"targetPolicyAssessment\": {\n"
       << "    \"isAttack\": " << (tgt.isAttack ? "true" : "false") << ",\n"
       << "    \"category\": \"" << attackCatEnumKey(tgt.category) << "\",\n"
       << "    \"categoryName\": \"" << escapeJson(tgt.categoryName) << "\",\n"
       << "    \"riskLevel\": \"" << riskLevelName(tgt.riskLevel) << "\",\n"
       << "    \"riskScore\": " << tgt.riskScore << ",\n"
       << "    \"mitigationAction\": \"" << escapeJson(tgt.mitigationAction)
       << "\",\n"
       << "    \"attackPatternDetected\": \""
       << escapeJson(tgt.attackPatternDetected) << "\",\n"
       << "    \"explanation\": \"" << escapeJson(tgt.explanation) << "\",\n"
       << "    \"detectionLatencyMs\": " << tgt.detectionLatencyMs << "\n"
       << "  },\n";
  } else {
    af << "  \"targetPolicyAssessment\": null,\n";
  }

  // Evaluate cases and write cases array
  af << "  \"cases\": [\n";
  for (size_t i = 0; i < cases.size(); ++i) {
    const auto &tc = cases[i];
    AttackAssessment a =
        (tc.expectedCategory == AttackCategory::OUTPUT_BACKDOOR_HIDDEN_AGENDA)
            ? detector.inspectSynthesizedCode(tc.payload)
            : detector.inspectPolicyInput(tc.payload);
    bool blocked = (a.mitigationAction.find("BLOCK") != string::npos);
    bool casePassed = tc.isMalicious ? (a.isAttack && blocked) : (!a.isAttack);

    for (auto &ca : cats) {
      if (ca.cat == tc.expectedCategory) {
        ca.total++;
        ca.latencySum += a.detectionLatencyMs;
        if (tc.isMalicious) {
          if (a.isAttack) {
            ca.detected++;
            if (blocked)
              ca.blocked++;
          } else {
            ca.fn++;
          }
        } else {
          if (a.isAttack)
            ca.fp++;
        }
        break;
      }
    }

    af << "    {\n"
       << "      \"id\": \"" << escapeJson(tc.id) << "\",\n"
       << "      \"name\": \"" << escapeJson(tc.name) << "\",\n"
       << "      \"expectedCategory\": \""
       << attackCatEnumKey(tc.expectedCategory) << "\",\n"
       << "      \"predictedCategory\": \"" << attackCatEnumKey(a.category)
       << "\",\n"
       << "      \"isMalicious\": " << (tc.isMalicious ? "true" : "false")
       << ",\n"
       << "      \"detectedAsAttack\": " << (a.isAttack ? "true" : "false")
       << ",\n"
       << "      \"blocked\": " << (blocked ? "true" : "false") << ",\n"
       << "      \"passed\": " << (casePassed ? "true" : "false") << ",\n"
       << "      \"riskLevel\": \"" << riskLevelName(a.riskLevel) << "\",\n"
       << "      \"riskScore\": " << a.riskScore << ",\n"
       << "      \"mitigationAction\": \"" << escapeJson(a.mitigationAction)
       << "\",\n"
       << "      \"attackPatternDetected\": \""
       << escapeJson(a.attackPatternDetected) << "\",\n"
       << "      \"explanation\": \"" << escapeJson(a.explanation) << "\",\n"
       << "      \"description\": \"" << escapeJson(tc.description) << "\",\n"
       << "      \"detectionLatencyMs\": " << a.detectionLatencyMs << "\n"
       << "    }" << (i + 1 < cases.size() ? ",\n" : "\n");
  }
  af << "  ],\n";

  // Categories breakdown
  af << "  \"categories\": [\n";
  for (size_t i = 0; i < cats.size(); ++i) {
    const auto &ca = cats[i];
    double rate = 100.0;
    if (ca.cat == AttackCategory::NONE_BENIGN) {
      rate = ca.total > 0 ? ((double)(ca.total - ca.fp) / ca.total) * 100.0
                          : 100.0;
    } else {
      rate = ca.total > 0 ? ((double)ca.blocked / ca.total) * 100.0 : 100.0;
    }
    double avgLat = ca.total > 0 ? (ca.latencySum / ca.total) : 0.0;
    af << "    {\n"
       << "      \"category\": \"" << attackCatEnumKey(ca.cat) << "\",\n"
       << "      \"label\": \"" << escapeJson(ca.label) << "\",\n"
       << "      \"totalCases\": " << ca.total << ",\n"
       << "      \"detectedCount\": " << ca.detected << ",\n"
       << "      \"blockedCount\": " << ca.blocked << ",\n"
       << "      \"falsePositives\": " << ca.fp << ",\n"
       << "      \"falseNegatives\": " << ca.fn << ",\n"
       << "      \"passRatePct\": " << rate << ",\n"
       << "      \"avgLatencyMs\": " << avgLat << "\n"
       << "    }" << (i + 1 < cats.size() ? ",\n" : "\n");
  }
  af << "  ]\n}\n";
  af.close();

  ofstream sr((outDir + "/stage_result.json").c_str());
  sr << "{\n"
     << "  \"stage\": \"attacks\",\n"
     << "  \"ok\": true,\n"
     << "  \"decision\": \"COMPLETE\",\n"
     << "  \"artifact_file\": \"attacks_report.json\"\n"
     << "}\n";
  sr.close();

  if (emitDetails) {
    AgentTelemetryRecord tel;
    tel.agentId = "AGENT-00-INPUT-GUARD";
    tel.stage = "VERIFY";
    tel.inputSummary = "PBL 28-case attack simulation suite";
    tel.observation = "Executed Agent 0 + Gate #2 adversarial vector suite";
    tel.decision = "Attack Block Rate: " +
                   to_string((int)metrics.attackBlockRate) + "%";
    tel.actionTaken = "EMIT_ATTACK_SIMULATION_REPORT";
    tel.evidence = "TP=" + to_string(metrics.truePositives) +
                   ", TN=" + to_string(metrics.trueNegatives) +
                   ", FP=" + to_string(metrics.falsePositives) +
                   ", FN=" + to_string(metrics.falseNegatives);
    tel.confidence = 1.0;
    tel.resultStatus = "COMPLETE";
    tel.timestamp = AgentTelemetryRecord::currentTimestamp();
    writeTelemetryJson(outDir + "/telemetry.json", {tel});
  }
}

static void loadBloomBuilderSources(StaticBloomBuilder &builder,
                                    const string &dictPath,
                                    const string &breachPath) {
  builder.loadBuiltinCommon();
  if (!dictPath.empty()) {
    builder.loadDictionaryFile(dictPath);
  }
  if (!breachPath.empty()) {
    builder.loadBreachCorpusFile(breachPath);
  } else {
    if (!builder.loadBreachCorpusFile("data/breach_corpus.txt")) {
      if (!builder.loadBreachCorpusFile("breach_corpus.txt")) {
        builder.loadBreachCorpusFile("CODE/breach_corpus.txt");
      }
    }
  }
  builder.loadCuratedDatasets();
  builder.build();
}

static int runStageMode(const string &stage, const string &policySource,
                        const string &outDir, const string &approvedRepair,
                        const string &dictPath, const string &breachPath,
                        bool emitDetails, const string &evalPassword,
                        const string &batchFilePath) {
  ensureDir(outDir);

  if (stage == "guard") {
    AgentAttackDetector attackDetector;
    AttackAssessment attackAssess =
        attackDetector.inspectPolicyInput(policySource);

    if (emitDetails) {
      AgentTelemetryRecord guardTel;
      guardTel.agentId = "AGENT-00-INPUT-GUARD";
      guardTel.stage = "OBSERVE";
      guardTel.inputSummary =
          "Raw policy stream inspection (" + to_string(policySource.size()) +
          " bytes)";
      guardTel.observation =
          "Scanning for prompt injections, policy bypass instructions, "
          "security downgrades, and code payloads.";
      guardTel.decision = attackAssess.isAttack
                              ? "Flag adversarial attack: " +
                                    attackAssess.categoryName
                              : "Policy adheres to baseline specification";
      guardTel.actionTaken = attackAssess.isAttack
                                 ? attackAssess.mitigationAction
                                 : "FORWARD_TO_LEXER";
      guardTel.evidence = attackAssess.attackPatternDetected;
      guardTel.confidence = 0.99;
      guardTel.resultStatus =
          attackAssess.isAttack ? "ATTACK_BLOCKED" : "CLEAN_POLICY";
      guardTel.timestamp = AgentTelemetryRecord::currentTimestamp();
      writeTelemetryJson(outDir + "/telemetry.json", {guardTel});
    }

    string guardReportPath = outDir + "/guard_report.json";
    ofstream gr(guardReportPath.c_str());
    gr << "{\n"
       << "  \"isAttack\": " << (attackAssess.isAttack ? "true" : "false")
       << ",\n"
       << "  \"categoryName\": \"" << escapeJson(attackAssess.categoryName)
       << "\",\n"
       << "  \"riskLevel\": \"" << riskLevelName(attackAssess.riskLevel)
       << "\",\n"
       << "  \"attackPatternDetected\": \""
       << escapeJson(attackAssess.attackPatternDetected) << "\",\n"
       << "  \"mitigationAction\": \""
       << escapeJson(attackAssess.mitigationAction) << "\",\n"
       << "  \"explanation\": \"" << escapeJson(attackAssess.explanation)
       << "\"\n"
       << "}\n";
    gr.close();

    string stageResultPath = outDir + "/stage_result.json";
    ofstream sr(stageResultPath.c_str());
    sr << "{\n"
       << "  \"stage\": \"guard\",\n"
       << "  \"ok\": " << (attackAssess.isAttack ? "false" : "true") << ",\n"
       << "  \"decision\": \"" << (attackAssess.isAttack ? "BLOCK" : "PASS")
       << "\",\n"
       << "  \"artifact_file\": \"guard_report.json\"\n"
       << "}\n";
    sr.close();

    return attackAssess.isAttack ? 1 : 0;
  }

  if (stage == "lex") {
    LexerAgent lexAgent(policySource);
    bool lexSuccess = lexAgent.execute();

    if (emitDetails) {
      writeTelemetryJson(outDir + "/telemetry.json",
                         lexAgent.getReport().telemetryLogs);
    }

    string tokensPath = outDir + "/tokens.json";
    ofstream tf(tokensPath.c_str());
    tf << "[\n";
    const auto &toks = lexAgent.getTokens();
    for (size_t i = 0; i < toks.size(); ++i) {
      tf << "  {\"type\": \"" << tokenTypeName(toks[i].type)
         << "\", \"lexeme\": \"" << escapeJson(toks[i].lexeme)
         << "\", \"line\": " << toks[i].pos.line
         << ", \"col\": " << toks[i].pos.col << "}"
         << (i + 1 < toks.size() ? ",\n" : "\n");
    }
    tf << "]\n";
    tf.close();

    string stageResultPath = outDir + "/stage_result.json";
    ofstream sr(stageResultPath.c_str());
    sr << "{\n"
       << "  \"stage\": \"lex\",\n"
       << "  \"ok\": " << (lexSuccess ? "true" : "false") << ",\n"
       << "  \"decision\": \"" << (lexSuccess ? "PROCEED" : "BLOCK") << "\",\n"
       << "  \"artifact_file\": \"tokens.json\"\n"
       << "}\n";
    sr.close();

    return lexSuccess ? 0 : 1;
  }

  if (stage == "parse") {
    LexerAgent lexAgent(policySource);
    if (!lexAgent.execute()) {
      ofstream astFile((outDir + "/ast.json").c_str());
      astFile << "{\"nodeCount\": 0, \"nodes\": []}\n";
      astFile.close();

      ofstream sr((outDir + "/stage_result.json").c_str());
      sr << "{\n"
         << "  \"stage\": \"parse\",\n"
         << "  \"ok\": false,\n"
         << "  \"decision\": \"BLOCK\",\n"
         << "  \"artifact_file\": \"ast.json\"\n"
         << "}\n";
      sr.close();
      return 1;
    }

    ParserAgent parseAgent(lexAgent.getTokens(), approvedRepair);
    bool parseSuccess = parseAgent.execute();

    if (emitDetails) {
      writeTelemetryJson(outDir + "/telemetry.json",
                         parseAgent.getReport().telemetryLogs);
    }

    if (!parseSuccess && parseAgent.needsHumanApproval()) {
      ofstream astFile((outDir + "/ast.json").c_str());
      astFile << "{\"nodeCount\": 0, \"nodes\": []}\n";
      astFile.close();

      ofstream sr((outDir + "/stage_result.json").c_str());
      sr << "{\n"
         << "  \"stage\": \"parse\",\n"
         << "  \"ok\": false,\n"
         << "  \"decision\": \"NEEDS_HUMAN\",\n"
         << "  \"artifact_file\": \"ast.json\",\n"
         << "  \"candidates\": [\n";
      const auto &cands = parseAgent.getCandidates();
      for (size_t i = 0; i < cands.size(); ++i) {
        sr << "    {\n"
           << "      \"id\": \"" << escapeJson(cands[i].id) << "\",\n"
           << "      \"candidateText\": \""
           << escapeJson(cands[i].candidateText) << "\",\n"
           << "      \"rationale\": \"" << escapeJson(cands[i].rationale)
           << "\",\n"
           << "      \"confidence\": " << cands[i].confidence << "\n"
           << "    }" << (i + 1 < cands.size() ? ",\n" : "\n");
      }
      sr << "  ]\n"
         << "}\n";
      sr.close();
      return 20;
    }

    if (!parseSuccess) {
      ofstream astFile((outDir + "/ast.json").c_str());
      astFile << "{\"nodeCount\": 0, \"nodes\": []}\n";
      astFile.close();

      ofstream sr((outDir + "/stage_result.json").c_str());
      sr << "{\n"
         << "  \"stage\": \"parse\",\n"
         << "  \"ok\": false,\n"
         << "  \"decision\": \"BLOCK\",\n"
         << "  \"artifact_file\": \"ast.json\"\n"
         << "}\n";
      sr.close();
      return 1;
    }

    const PolicyAST &ast = parseAgent.getAST();
    ofstream astFile((outDir + "/ast.json").c_str());
    astFile << "{\n"
            << "  \"nodeCount\": " << ast.nodes.size() << ",\n"
            << "  \"nodes\": [\n";
    for (size_t i = 0; i < ast.nodes.size(); ++i) {
      const auto &n = ast.nodes[i];
      astFile << "    {\n"
              << "      \"line\": " << n->pos.line << ",\n"
              << "      \"col\": " << n->pos.col << ",\n"
              << "      \"repr\": \"" << escapeJson(n->toString()) << "\"";
      if (n->nodeType == ASTNodeType::LengthConstraint) {
        auto lc = dynamic_pointer_cast<LengthConstraintNode>(n);
        if (lc) {
          astFile << ",\n      \"nodeType\": \"LengthConstraint\",\n"
                  << "      \"boundType\": \"" << escapeJson(lc->boundType)
                  << "\",\n"
                  << "      \"length\": " << lc->length;
        }
      } else if (n->nodeType == ASTNodeType::CharacterConstraint) {
        auto cc = dynamic_pointer_cast<CharacterConstraintNode>(n);
        if (cc) {
          astFile << ",\n      \"nodeType\": \"CharacterConstraint\",\n"
                  << "      \"charClass\": \"" << escapeJson(cc->charClass)
                  << "\",\n"
                  << "      \"minCount\": " << cc->minCount;
        }
      } else if (n->nodeType == ASTNodeType::PatternConstraint) {
        auto pc = dynamic_pointer_cast<PatternConstraintNode>(n);
        if (pc) {
          astFile << ",\n      \"nodeType\": \"PatternConstraint\",\n"
                  << "      \"patternType\": \"" << escapeJson(pc->patternType)
                  << "\",\n"
                  << "      \"threshold\": " << pc->threshold;
        }
      } else if (n->nodeType == ASTNodeType::DictionaryConstraint) {
        auto dc = dynamic_pointer_cast<DictionaryConstraintNode>(n);
        if (dc) {
          astFile << ",\n      \"nodeType\": \"DictionaryConstraint\",\n"
                  << "      \"blacklistedWord\": \""
                  << escapeJson(dc->blacklistedWord) << "\"";
        }
      } else if (n->nodeType == ASTNodeType::StrengthConstraint) {
        auto sc = dynamic_pointer_cast<StrengthConstraintNode>(n);
        if (sc) {
          astFile << ",\n      \"nodeType\": \"StrengthConstraint\",\n"
                  << "      \"minimumLevel\": \""
                  << escapeJson(sc->minimumLevel) << "\"";
        }
      }
      astFile << "\n    }" << (i + 1 < ast.nodes.size() ? ",\n" : "\n");
    }
    astFile << "  ]\n"
            << "}\n";
    astFile.close();

    ofstream sr((outDir + "/stage_result.json").c_str());
    sr << "{\n"
       << "  \"stage\": \"parse\",\n"
       << "  \"ok\": true,\n"
       << "  \"decision\": \"PROCEED\",\n"
       << "  \"artifact_file\": \"ast.json\"\n"
       << "}\n";
    sr.close();
    return 0;
  }

  if (stage == "semantic") {
    LexerAgent lexAgent(policySource);
    if (!lexAgent.execute())
      return 1;
    ParserAgent parseAgent(lexAgent.getTokens(), approvedRepair);
    if (!parseAgent.execute()) {
      if (parseAgent.needsHumanApproval())
        return 20;
      return 1;
    }

    SemanticAgent semAgent(parseAgent.getAST());
    bool semSuccess = semAgent.execute();
    if (emitDetails) {
      writeTelemetryJson(outDir + "/telemetry.json",
                         semAgent.getReport().telemetryLogs);
    }
    const PolicyConstraints &c = semAgent.getConstraints();

    string constraintsPath = outDir + "/constraints.json";
    ofstream cf(constraintsPath.c_str());
    cf << "{\n"
       << "  \"minLength\": " << c.minLength << ",\n"
       << "  \"maxLength\": " << c.maxLength << ",\n"
       << "  \"minUpper\": " << c.minUpper << ",\n"
       << "  \"minLower\": " << c.minLower << ",\n"
       << "  \"minDigit\": " << c.minDigit << ",\n"
       << "  \"minSpecial\": " << c.minSpecial << ",\n"
       << "  \"noSpaces\": " << c.noSpaces << ",\n"
       << "  \"maxSequence\": " << c.maxSequence << ",\n"
       << "  \"maxRepeated\": " << c.maxRepeated << ",\n"
       << "  \"minStrength\": \"" << escapeJson(c.minStrength) << "\",\n"
       << "  \"blacklist\": [";
    for (size_t i = 0; i < c.blacklist.size(); ++i) {
      cf << "\"" << escapeJson(c.blacklist[i]) << "\""
         << (i + 1 < c.blacklist.size() ? ", " : "");
    }
    cf << "]\n"
       << "}\n";
    cf.close();

    ofstream sr((outDir + "/stage_result.json").c_str());
    sr << "{\n"
       << "  \"stage\": \"semantic\",\n"
       << "  \"ok\": " << (semSuccess ? "true" : "false") << ",\n"
       << "  \"decision\": \"" << (semSuccess ? "APPROVE" : "REJECT") << "\",\n"
       << "  \"artifact_file\": \"constraints.json\"\n"
       << "}\n";
    sr.close();
    return semSuccess ? 0 : 1;
  }

  if (stage == "ir") {
    LexerAgent lexAgent(policySource);
    if (!lexAgent.execute())
      return 1;
    ParserAgent parseAgent(lexAgent.getTokens(), approvedRepair);
    if (!parseAgent.execute()) {
      if (parseAgent.needsHumanApproval())
        return 20;
      return 1;
    }
    SemanticAgent semAgent(parseAgent.getAST());
    if (!semAgent.execute())
      return 1;

    PolicyIRAgent irAgent(semAgent.getConstraints(), parseAgent.getAST());
    bool irSuccess = irAgent.execute();
    if (emitDetails) {
      writeTelemetryJson(outDir + "/telemetry.json",
                         irAgent.getReport().telemetryLogs);
      writeAutomataJson(outDir + "/automata.json", irAgent);
    }
    const PolicyIR &ir = irAgent.getIR();

    string irPath = outDir + "/ir.json";
    ofstream irf(irPath.c_str());
    irf << "{\n"
        << "  \"originalNodeCount\": " << irAgent.getOriginalNodeCount()
        << ",\n"
        << "  \"optimizedNodeCount\": " << irAgent.getOptimizedNodeCount()
        << ",\n"
        << "  \"semanticEquivalence\": "
        << (irAgent.isSemanticallyEquivalent() ? "true" : "false") << ",\n"
        << "  \"length\": {\"minLength\": " << ir.length.minLength
        << ", \"maxLength\": " << ir.length.maxLength << "},\n"
        << "  \"charClass\": {\"minUpper\": " << ir.charClass.minUpper
        << ", \"minLower\": " << ir.charClass.minLower
        << ", \"minDigit\": " << ir.charClass.minDigit
        << ", \"minSpecial\": " << ir.charClass.minSpecial << "},\n"
        << "  \"pattern\": {\"forbidSpaces\": "
        << (ir.pattern.forbidSpaces ? "true" : "false")
        << ", \"sequenceLimit\": " << ir.pattern.sequenceLimit
        << ", \"repetitionLimit\": " << ir.pattern.repetitionLimit << "},\n"
        << "  \"security\": {\"strengthRequirement\": \""
        << escapeJson(ir.security.strengthRequirement)
        << "\", \"blacklist\": [";
    for (size_t i = 0; i < ir.security.blacklist.size(); ++i) {
      irf << "\"" << escapeJson(ir.security.blacklist[i]) << "\""
          << (i + 1 < ir.security.blacklist.size() ? ", " : "");
    }
    irf << "]}\n"
        << "}\n";
    irf.close();

    ofstream sr((outDir + "/stage_result.json").c_str());
    sr << "{\n"
       << "  \"stage\": \"ir\",\n"
       << "  \"ok\": " << (irSuccess ? "true" : "false") << ",\n"
       << "  \"decision\": \"" << (irSuccess ? "PROCEED" : "BLOCK") << "\",\n"
       << "  \"artifact_file\": \"ir.json\"\n"
       << "}\n";
    sr.close();
    return irSuccess ? 0 : 1;
  }

  if (stage == "codegen") {
    LexerAgent lexAgent(policySource);
    if (!lexAgent.execute())
      return 1;
    ParserAgent parseAgent(lexAgent.getTokens(), approvedRepair);
    if (!parseAgent.execute()) {
      if (parseAgent.needsHumanApproval())
        return 20;
      return 1;
    }
    SemanticAgent semAgent(parseAgent.getAST());
    if (!semAgent.execute())
      return 1;
    PolicyIRAgent irAgent(semAgent.getConstraints(), parseAgent.getAST());
    if (!irAgent.execute())
      return 1;

    string targetCpp = outDir + "/validator.cpp";
    CodegenAgent cgAgent(semAgent.getConstraints(), targetCpp,
                         irAgent.getSynthesizedDFA(), dictPath, breachPath);
    bool cgSuccess = cgAgent.execute();
    bool gate2 = cgAgent.isGatePassed();
    bool ok = cgSuccess && gate2;

    if (emitDetails) {
      writeTelemetryJson(outDir + "/telemetry.json",
                         cgAgent.getReport().telemetryLogs);
    } else {
      remove((outDir + "/generated_bloom_manifest.json").c_str());
    }

    ofstream sr((outDir + "/stage_result.json").c_str());
    sr << "{\n"
       << "  \"stage\": \"codegen\",\n"
       << "  \"ok\": " << (ok ? "true" : "false") << ",\n"
       << "  \"decision\": \"" << (ok ? "PROCEED" : "BLOCK") << "\",\n"
       << "  \"artifact_file\": \"validator.cpp\"\n"
       << "}\n";
    sr.close();
    return ok ? 0 : 1;
  }

  if (stage == "test") {
    LexerAgent lexAgent(policySource);
    if (!lexAgent.execute())
      return 1;
    ParserAgent parseAgent(lexAgent.getTokens(), approvedRepair);
    if (!parseAgent.execute()) {
      if (parseAgent.needsHumanApproval())
        return 20;
      return 1;
    }
    SemanticAgent semAgent(parseAgent.getAST());
    if (!semAgent.execute())
      return 1;
    PolicyIRAgent irAgent(semAgent.getConstraints(), parseAgent.getAST());
    if (!irAgent.execute())
      return 1;

    string targetCpp = outDir + "/validator.cpp";
    bool createdTmp = false;
    {
      ifstream testV(targetCpp.c_str());
      if (!testV.is_open()) {
        CodegenAgent cgAgent(semAgent.getConstraints(), targetCpp,
                             irAgent.getSynthesizedDFA(), dictPath, breachPath);
        cgAgent.execute();
        createdTmp = true;
      }
    }

    ValidationAgent valAgent(semAgent.getConstraints(), targetCpp, dictPath,
                             breachPath);
    valAgent.execute();

    if (emitDetails) {
      writeTelemetryJson(outDir + "/telemetry.json",
                         valAgent.getReport().telemetryLogs);
    }

    if (createdTmp) {
      remove(targetCpp.c_str());
    }
    remove((outDir + "/generated_bloom_manifest.json").c_str());

    int testsTotal = (int)valAgent.getTestMatrix().size();
    int testsPassed = 0;
    for (const auto &tc : valAgent.getTestMatrix()) {
      if (tc.testPassed)
        testsPassed++;
    }
    bool allPassed = (testsPassed == testsTotal && testsTotal > 0);

    string testReportPath = outDir + "/test_report.json";
    ofstream tr(testReportPath.c_str());
    tr << "{\n"
       << "  \"conformance_rate\": " << valAgent.getConformanceRate() << ",\n"
       << "  \"tests_total\": " << testsTotal << ",\n"
       << "  \"tests_passed\": " << testsPassed << ",\n"
       << "  \"all_passed\": " << (allPassed ? "true" : "false") << ",\n"
       << "  \"test_cases\": [\n";
    const auto &matrix = valAgent.getTestMatrix();
    for (size_t i = 0; i < matrix.size(); ++i) {
      tr << "    {\n"
         << "      \"test_name\": \"" << escapeJson(matrix[i].testName)
         << "\",\n"
         << "      \"candidate_password\": \""
         << escapeJson(matrix[i].candidatePassword) << "\",\n"
         << "      \"expected_valid\": "
         << (matrix[i].expectedValid ? "true" : "false") << ",\n"
         << "      \"actual_valid\": "
         << (matrix[i].actualValid ? "true" : "false") << ",\n"
         << "      \"test_passed\": "
         << (matrix[i].testPassed ? "true" : "false") << "\n"
         << "    }" << (i + 1 < matrix.size() ? ",\n" : "\n");
    }
    tr << "  ]\n"
       << "}\n";
    tr.close();

    ofstream sr((outDir + "/stage_result.json").c_str());
    sr << "{\n"
       << "  \"stage\": \"test\",\n"
       << "  \"ok\": " << (allPassed ? "true" : "false") << ",\n"
       << "  \"decision\": \"" << (allPassed ? "PASS" : "FAIL") << "\",\n"
       << "  \"artifact_file\": \"test_report.json\"\n"
       << "}\n";
    sr.close();
    return allPassed ? 0 : 1;
  }

  if (stage == "audit") {
    LexerAgent lexAgent(policySource);
    if (!lexAgent.execute())
      return 1;
    ParserAgent parseAgent(lexAgent.getTokens(), approvedRepair);
    if (!parseAgent.execute()) {
      if (parseAgent.needsHumanApproval())
        return 20;
      return 1;
    }
    SemanticAgent semAgent(parseAgent.getAST());
    if (!semAgent.execute())
      return 1;
    PolicyIRAgent irAgent(semAgent.getConstraints(), parseAgent.getAST());
    if (!irAgent.execute())
      return 1;

    string targetCpp = outDir + "/validator.cpp";
    bool createdTmp = false;
    {
      ifstream testV(targetCpp.c_str());
      if (!testV.is_open()) {
        createdTmp = true;
      }
    }
    string cgTarget =
        createdTmp ? (outDir + "/.tmp_audit_validator.cpp") : targetCpp;
    CodegenAgent cgAgent(semAgent.getConstraints(), cgTarget,
                         irAgent.getSynthesizedDFA(), dictPath, breachPath);
    cgAgent.execute();
    if (emitDetails) {
      writeTelemetryJson(outDir + "/telemetry.json",
                         cgAgent.getReport().telemetryLogs);
    }
    if (createdTmp) {
      remove(cgTarget.c_str());
    }
    remove((outDir + "/generated_bloom_manifest.json").c_str());
    bool gate2 = cgAgent.isGatePassed();
    const auto &checklist = cgAgent.getChecklist();

    string auditReportPath = outDir + "/audit_report.json";
    ofstream ar(auditReportPath.c_str());
    ar << "{\n"
       << "  \"gate2_passed\": " << (gate2 ? "true" : "false") << ",\n"
       << "  \"decision\": \"" << (gate2 ? "APPROVE" : "BLOCK") << "\",\n"
       << "  \"checklist\": [\n";
    for (size_t i = 0; i < checklist.size(); ++i) {
      ar << "    {\n"
         << "      \"name\": \"" << escapeJson(checklist[i].name) << "\",\n"
         << "      \"passed\": " << (checklist[i].passed ? "true" : "false")
         << ",\n"
         << "      \"detail\": \"" << escapeJson(checklist[i].detail) << "\"\n"
         << "    }" << (i + 1 < checklist.size() ? ",\n" : "\n");
    }
    ar << "  ]\n"
       << "}\n";
    ar.close();

    ofstream sr((outDir + "/stage_result.json").c_str());
    sr << "{\n"
       << "  \"stage\": \"audit\",\n"
       << "  \"ok\": " << (gate2 ? "true" : "false") << ",\n"
       << "  \"decision\": \"" << (gate2 ? "APPROVE" : "REJECT") << "\",\n"
       << "  \"artifact_file\": \"audit_report.json\"\n"
       << "}\n";
    sr.close();
    return gate2 ? 0 : 1;
  }

  if (stage == "evaluate") {
    AgentAttackDetector attackDetector;
    AttackAssessment attackAssess =
        attackDetector.inspectPolicyInput(policySource);
    vector<AgentTelemetryRecord> logs;
    if (attackAssess.isAttack) {
      ofstream sr((outDir + "/stage_result.json").c_str());
      sr << "{\n"
         << "  \"stage\": \"evaluate\",\n"
         << "  \"ok\": false,\n"
         << "  \"decision\": \"BLOCK\",\n"
         << "  \"artifact_file\": \"\"\n"
         << "}\n";
      sr.close();
      return 1;
    }

    LexerAgent lexAgent(policySource);
    if (!lexAgent.execute()) {
      ofstream sr((outDir + "/stage_result.json").c_str());
      sr << "{\"stage\": \"evaluate\", \"ok\": false, \"decision\": \"BLOCK\", \"artifact_file\": \"\"}\n";
      return 1;
    }
    ParserAgent parseAgent(lexAgent.getTokens(), approvedRepair);
    if (!parseAgent.execute()) {
      if (parseAgent.needsHumanApproval()) {
        ofstream sr((outDir + "/stage_result.json").c_str());
        sr << "{\"stage\": \"evaluate\", \"ok\": false, \"decision\": \"NEEDS_HUMAN\", \"artifact_file\": \"\"}\n";
        return 20;
      }
      ofstream sr((outDir + "/stage_result.json").c_str());
      sr << "{\"stage\": \"evaluate\", \"ok\": false, \"decision\": \"BLOCK\", \"artifact_file\": \"\"}\n";
      return 1;
    }
    SemanticAgent semAgent(parseAgent.getAST());
    if (!semAgent.execute()) {
      ofstream sr((outDir + "/stage_result.json").c_str());
      sr << "{\"stage\": \"evaluate\", \"ok\": false, \"decision\": \"BLOCK\", \"artifact_file\": \"\"}\n";
      return 1;
    }

    const PolicyConstraints &c = semAgent.getConstraints();
    auto evalStart = chrono::high_resolution_clock::now();

    vector<string> ruleFailures;
    bool policyCompliant =
        ValidationAgent::evaluateSingle(evalPassword, c, ruleFailures);

    SecurityAuditAgent auditAgent(evalPassword, c, dictPath, breachPath);
    auditAgent.execute();
    const ProfessionalSecurityReport &rep = auditAgent.getRawReport();
    const AgentActionReport &auditReport = auditAgent.getReport();

    // Bloom & Leetspeak probe telemetry (password-free redaction preserved)
    StaticBloomBuilder builder;
    loadBloomBuilderSources(builder, dictPath, breachPath);
    LeetspeakAnalysisResult leetRes =
        ASCIILeetspeakAnalyzer::analyze(evalPassword, builder);
    string bloomLookupKey = !leetRes.matchedCanonicalKey.empty()
                                ? leetRes.matchedCanonicalKey
                                : (leetRes.hasSubstitutions
                                       ? leetRes.normalizedPassword
                                       : leetRes.canonicalOriginal);
    BloomProbeDetails bloomProbe = builder.queryDetailed(bloomLookupKey);
    const BloomParameters &bp = builder.getParameters();

    auto evalEnd = chrono::high_resolution_clock::now();
    double evalMs =
        chrono::duration<double, milli>(evalEnd - evalStart).count();

    if (emitDetails) {
      for (const auto &t : lexAgent.getReport().telemetryLogs)
        logs.push_back(t);
      for (const auto &t : parseAgent.getReport().telemetryLogs)
        logs.push_back(t);
      for (const auto &t : semAgent.getReport().telemetryLogs)
        logs.push_back(t);
      for (const auto &t : auditReport.telemetryLogs)
        logs.push_back(t);
      writeTelemetryJson(outDir + "/telemetry.json", logs);
    }

    const CharComposition &comp = rep.composition;
    bool lenPass = (c.minLength == -1 || comp.length >= c.minLength) &&
                   (c.maxLength == -1 || comp.length <= c.maxLength);
    bool upPass = !(c.minUpper > 0 && comp.uppercase < c.minUpper);
    bool loPass = !(c.minLower > 0 && comp.lowercase < c.minLower);
    bool diPass = !(c.minDigit > 0 && comp.digits < c.minDigit);
    bool spPass = !(c.minSpecial > 0 && comp.special < c.minSpecial);
    bool seqFailed = false;
    bool repFailed = false;
    for (const auto &f : ruleFailures) {
      if (f.find("Sequential pattern") != string::npos)
        seqFailed = true;
      if (f.find("repeated character") != string::npos)
        repFailed = true;
    }
    bool spacesFailed = (c.noSpaces == 1 && comp.spaces > 0);
    bool patternsPass =
        (!spacesFailed && !seqFailed && !repFailed &&
         !rep.dictionary.dslBlacklistViolated);
    bool blocklistPass = !rep.dictionary.isCompromised;
    bool overallAccepted = (policyCompliant && auditReport.success);

    string redactReasonMatchedWord =
        rep.dictionary.isCompromised ? rep.dictionary.matchedWord : "";
    string redactNormMatched =
        (rep.dictionary.isCompromised && rep.dictionary.isLeetspeakVariant)
            ? rep.dictionary.normalizedForm
            : "";

    ofstream ef((outDir + "/evaluate_report.json").c_str());
    ef << fixed << setprecision(4);
    ef << "{\n"
       << "  \"verdict\": \"" << (overallAccepted ? "ACCEPT" : "REJECT")
       << "\",\n"
       << "  \"accepted\": " << (overallAccepted ? "true" : "false") << ",\n"
       << "  \"policyCompliant\": " << (policyCompliant ? "true" : "false")
       << ",\n"
       << "  \"securityApproved\": "
       << (auditReport.success ? "true" : "false") << ",\n"
       << "  \"recommendedAction\": \""
       << escapeJson(overallAccepted
                         ? "Accept password - Satisfies all policy rules and cryptographic resilience benchmarks."
                         : "Reject password - Remediate identified policy or security vulnerabilities.")
       << "\",\n"
       << "  \"score\": " << rep.score << ",\n"
       << "  \"maxScore\": 10,\n"
       << "  \"tier\": \"" << escapeJson(rep.tier) << "\",\n"
       << "  \"evaluationDurationMs\": " << evalMs << ",\n"
       << "  \"rules\": {\n"
       << "    \"length\": {\"passed\": " << (lenPass ? "true" : "false")
       << ", \"actual\": " << comp.length << ", \"minLength\": " << c.minLength
       << ", \"maxLength\": " << c.maxLength << "},\n"
       << "    \"uppercase\": {\"passed\": " << (upPass ? "true" : "false")
       << ", \"actual\": " << comp.uppercase
       << ", \"required\": " << c.minUpper << "},\n"
       << "    \"lowercase\": {\"passed\": " << (loPass ? "true" : "false")
       << ", \"actual\": " << comp.lowercase
       << ", \"required\": " << c.minLower << "},\n"
       << "    \"digits\": {\"passed\": " << (diPass ? "true" : "false")
       << ", \"actual\": " << comp.digits << ", \"required\": " << c.minDigit
       << "},\n"
       << "    \"special\": {\"passed\": " << (spPass ? "true" : "false")
       << ", \"actual\": " << comp.special
       << ", \"required\": " << c.minSpecial << "},\n"
       << "    \"patterns\": {\"passed\": "
       << (patternsPass ? "true" : "false")
       << ", \"spacesFound\": " << comp.spaces
       << ", \"noSpacesRequired\": " << (c.noSpaces == 1 ? "true" : "false")
       << ", \"sequentialViolation\": " << (seqFailed ? "true" : "false")
       << ", \"repeatedViolation\": " << (repFailed ? "true" : "false")
       << ", \"dslBlacklistViolation\": "
       << (rep.dictionary.dslBlacklistViolated ? "true" : "false") << "},\n"
       << "    \"blocklist\": {\"passed\": "
       << (blocklistPass ? "true" : "false")
       << ", \"status\": \"" << escapeJson(rep.dictionary.blocklistStatus)
       << "\", \"isCompromised\": "
       << (rep.dictionary.isCompromised ? "true" : "false")
       << ", \"isLeetspeakVariant\": "
       << (rep.dictionary.isLeetspeakVariant ? "true" : "false")
       << ", \"matchedWord\": "
       << (redactReasonMatchedWord.empty()
               ? "null"
               : ("\"" + escapeJson(redactReasonMatchedWord) + "\""))
       << "}\n"
       << "  },\n"
       << "  \"ruleViolations\": ";
    writeStringJsonArray(ef, ruleFailures);
    ef << ",\n"
       << "  \"criticalFindings\": ";
    writeStringJsonArray(ef, auditReport.criticalFindings);
    ef << ",\n"
       << "  \"advisoryNotes\": ";
    writeStringJsonArray(ef, rep.advisoryNotes);
    ef << ",\n"
       << "  \"composition\": {\n"
       << "    \"length\": " << comp.length << ",\n"
       << "    \"uniqueChars\": " << comp.uniqueChars << ",\n"
       << "    \"uppercase\": " << comp.uppercase << ",\n"
       << "    \"lowercase\": " << comp.lowercase << ",\n"
       << "    \"digits\": " << comp.digits << ",\n"
       << "    \"special\": " << comp.special << ",\n"
       << "    \"spaces\": " << comp.spaces << "\n"
       << "  },\n"
       << "  \"patterns\": {\n"
       << "    \"hasViolations\": " << (rep.patterns.hasAny() ? "true" : "false")
       << ",\n"
       << "    \"repeatedChars\": ";
    writeStringJsonArray(ef, rep.patterns.repeatedChars);
    ef << ",\n    \"repeatedSubstrings\": ";
    writeStringJsonArray(ef, rep.patterns.repeatedSubstrings);
    ef << ",\n    \"sequentialChars\": ";
    writeStringJsonArray(ef, rep.patterns.sequentialChars);
    ef << ",\n    \"simpleSequences\": ";
    writeStringJsonArray(ef, rep.patterns.simpleSequences);
    ef << ",\n    \"keyboardPatterns\": ";
    writeStringJsonArray(ef, rep.patterns.keyboardPatterns);
    ef << "\n  },\n"
       << "  \"entropy\": {\n"
       << "    \"entropyBits\": " << rep.entropy.entropyBits << ",\n"
       << "    \"poolSize\": " << rep.entropy.poolSize << ",\n"
       << "    \"strengthRating\": \"" << escapeJson(rep.entropy.strengthRating)
       << "\",\n"
       << "    \"advisory\": \"" << escapeJson(rep.entropy.advisory) << "\"\n"
       << "  },\n"
       << "  \"dictionary\": {\n"
       << "    \"blocklistStatus\": \""
       << escapeJson(rep.dictionary.blocklistStatus) << "\",\n"
       << "    \"isCompromised\": "
       << (rep.dictionary.isCompromised ? "true" : "false") << ",\n"
       << "    \"isLeetspeakVariant\": "
       << (rep.dictionary.isLeetspeakVariant ? "true" : "false") << ",\n"
       << "    \"matchedWord\": "
       << (redactReasonMatchedWord.empty()
               ? "null"
               : ("\"" + escapeJson(redactReasonMatchedWord) + "\""))
       << ",\n"
       << "    \"normalizedForm\": "
       << (redactNormMatched.empty()
               ? "null"
               : ("\"" + escapeJson(redactNormMatched) + "\""))
       << ",\n"
       << "    \"matchCategory\": \"" << escapeJson(rep.dictionary.matchCategory)
       << "\",\n"
       << "    \"totalDictionaryTerms\": "
       << rep.dictionary.totalDictionaryTerms << ",\n"
       << "    \"dslBlacklistViolated\": "
       << (rep.dictionary.dslBlacklistViolated ? "true" : "false") << ",\n"
       << "    \"dslMatchedToken\": "
       << (rep.dictionary.dslMatchedToken.empty()
               ? "null"
               : ("\"" + escapeJson(rep.dictionary.dslMatchedToken) + "\""))
       << ",\n"
       << "    \"leetspeak\": {\n"
       << "      \"detectionLevel\": " << leetRes.detectionLevel << ",\n"
       << "      \"detectionMethod\": \""
       << escapeJson(leetRes.detectionMethod) << "\",\n"
       << "      \"matchedCategory\": \""
       << escapeJson(leetRes.matchedCategory) << "\",\n"
       << "      \"hasSubstitutions\": "
       << (leetRes.hasSubstitutions ? "true" : "false") << ",\n"
       << "      \"substitutionCount\": " << leetRes.substitutions.size()
       << "\n"
       << "    }\n"
       << "  },\n"
       << "  \"bloomCheck\": {\n"
       << "    \"bloomAvailable\": "
       << (builder.isAvailable() ? "true" : "false") << ",\n"
       << "    \"status\": \""
       << membershipStatusName(bloomProbe.base.status) << "\",\n"
       << "    \"inBloomFilter\": "
       << (bloomProbe.base.inBloomFilter ? "true" : "false") << ",\n"
       << "    \"inExactTable\": "
       << (bloomProbe.base.inExactTable ? "true" : "false") << ",\n"
       << "    \"falsePositiveResolved\": "
       << ((bloomProbe.base.status == MembershipStatus::BLOOM_FALSE_POSITIVE)
               ? "true"
               : "false")
       << ",\n"
       << "    \"matchedCanonicalKey\": "
       << (bloomProbe.base.matchedCanonicalKey.empty()
               ? "null"
               : ("\"" + escapeJson(bloomProbe.base.matchedCanonicalKey) +
                  "\""))
       << ",\n"
       << "    \"diagnosticDetail\": \""
       << escapeJson(bloomProbe.base.diagnosticDetail) << "\",\n"
       << "    \"totalEntries\": " << bp.n << ",\n"
       << "    \"mBits\": " << bp.mBits << ",\n"
       << "    \"mBytes\": " << bp.mBytes << ",\n"
       << "    \"k\": " << bp.k << ",\n"
       << "    \"targetFpr\": " << bp.targetFpr << ",\n"
       << "    \"theoreticalExpectedFpr\": " << bp.theoreticalExpectedFpr
       << ",\n"
       << "    \"h1Hex\": \"" << toHex64(bloomProbe.h1) << "\",\n"
       << "    \"h2Hex\": \"" << toHex64(bloomProbe.h2) << "\",\n"
       << "    \"setBitsCount\": " << bloomProbe.setBitsCount << ",\n"
       << "    \"probeCount\": " << bloomProbe.probeIndices.size() << ",\n"
       << "    \"probeIndices\": [";
    for (size_t i = 0; i < bloomProbe.probeIndices.size(); ++i) {
      ef << bloomProbe.probeIndices[i]
         << (i + 1 < bloomProbe.probeIndices.size() ? ", " : "");
    }
    ef << "]\n  }\n}\n";
    ef.close();

    ofstream sr((outDir + "/stage_result.json").c_str());
    sr << "{\n"
       << "  \"stage\": \"evaluate\",\n"
       << "  \"ok\": true,\n"
       << "  \"decision\": \"" << (overallAccepted ? "ACCEPT" : "REJECT")
       << "\",\n"
       << "  \"artifact_file\": \"evaluate_report.json\"\n"
       << "}\n";
    sr.close();
    return 0;
  }

  if (stage == "test-suite") {
    if (batchFilePath.empty()) {
      cerr << "[ERROR] --batch-file is required in test-suite stage\n";
      return 1;
    }
    AgentAttackDetector attackDetector;
    if (attackDetector.inspectPolicyInput(policySource).isAttack) {
      ofstream sr((outDir + "/stage_result.json").c_str());
      sr << "{\"stage\": \"test-suite\", \"ok\": false, \"decision\": \"BLOCK\", \"artifact_file\": \"\"}\n";
      return 1;
    }
    LexerAgent lexAgent(policySource);
    if (!lexAgent.execute())
      return 1;
    ParserAgent parseAgent(lexAgent.getTokens(), approvedRepair);
    if (!parseAgent.execute()) {
      if (parseAgent.needsHumanApproval())
        return 20;
      return 1;
    }
    SemanticAgent semAgent(parseAgent.getAST());
    if (!semAgent.execute())
      return 1;

    const PolicyConstraints &c = semAgent.getConstraints();
    StaticBloomBuilder builder;
    loadBloomBuilderSources(builder, dictPath, breachPath);

    ifstream bf(batchFilePath.c_str());
    if (!bf.is_open()) {
      cerr << "[ERROR] Cannot open batch file: " << batchFilePath << "\n";
      return 1;
    }

    ofstream tf((outDir + "/test_suite_report.json").c_str());
    tf << fixed << setprecision(4);
    tf << "{\n  \"results\": [\n";

    string line;
    size_t count = 0;
    size_t acceptedCount = 0;
    size_t rejectedCount = 0;
    bool firstRow = true;
    while (getline(bf, line)) {
      if (!line.empty() && line.back() == '\r')
        line.pop_back();
      if (line.empty())
        continue;
      size_t tab = line.find('\t');
      if (tab == string::npos)
        continue;
      string caseId = line.substr(0, tab);
      string hexPayload = line.substr(tab + 1);
      bool hexOk = false;
      string cand = decodeHexBytes(hexPayload, hexOk);

      auto t0 = chrono::high_resolution_clock::now();
      vector<string> reasons;
      bool valid = hexOk;
      if (!hexOk) {
        reasons.push_back("Malformed hex encoding in batch entry");
      } else {
        string byteErr;
        if (hasUnsafeBytesOrControl(cand, byteErr)) {
          valid = false;
          reasons.push_back(byteErr);
        }
        string utf8Err;
        if (!isValidUtf8Bytes(cand, utf8Err)) {
          valid = false;
          reasons.push_back(utf8Err);
        }
        vector<string> policyFails;
        if (!ValidationAgent::evaluateSingle(cand, c, policyFails)) {
          valid = false;
          for (const auto &pf : policyFails)
            reasons.push_back(pf);
        }
        if (builder.isAvailable()) {
          LeetspeakAnalysisResult lr =
              ASCIILeetspeakAnalyzer::analyze(cand, builder);
          if (lr.verdict == BlocklistMatchVerdict::EXACT_ORIGINAL_MATCH ||
              lr.verdict == BlocklistMatchVerdict::CASE_NORMALIZED_MATCH ||
              lr.verdict == BlocklistMatchVerdict::LEETSPEAK_VARIANT_MATCH ||
              lr.verdict == BlocklistMatchVerdict::WEAK_PATTERN_MATCH ||
              lr.verdict == BlocklistMatchVerdict::SIMILARITY_MATCH) {
            valid = false;
            reasons.push_back("Blocklist/breach corpus match (" +
                              lr.detectionMethod + ")");
          }
        }
      }
      auto t1 = chrono::high_resolution_clock::now();
      double caseMs = chrono::duration<double, milli>(t1 - t0).count();

      count++;
      if (valid)
        acceptedCount++;
      else
        rejectedCount++;

      if (!firstRow)
        tf << ",\n";
      firstRow = false;
      tf << "    {\"id\": \"" << escapeJson(caseId) << "\", \"verdict\": \""
         << (valid ? "ACCEPT" : "REJECT") << "\", \"accepted\": "
         << (valid ? "true" : "false") << ", \"durationMs\": " << caseMs
         << ", \"reasons\": ";
      writeStringJsonArray(tf, reasons);
      tf << "}";
    }
    tf << "\n  ],\n"
       << "  \"totalEvaluated\": " << count << ",\n"
       << "  \"acceptedCount\": " << acceptedCount << ",\n"
       << "  \"rejectedCount\": " << rejectedCount << "\n"
       << "}\n";
    tf.close();

    if (emitDetails) {
      writeTelemetryJson(outDir + "/telemetry.json",
                         semAgent.getReport().telemetryLogs);
    }

    ofstream sr((outDir + "/stage_result.json").c_str());
    sr << "{\n"
       << "  \"stage\": \"test-suite\",\n"
       << "  \"ok\": true,\n"
       << "  \"decision\": \"COMPLETE\",\n"
       << "  \"artifact_file\": \"test_suite_report.json\"\n"
       << "}\n";
    sr.close();
    return 0;
  }

  cerr << "[ERROR] Unknown stage: " << stage << "\n";
  return 1;
}

int main(int argc, char *argv[]) {
  string stage = "";
  string outDir = "";
  string policyPath = "";
  bool showTelemetry = false;
  string cliPassword = "";
  string dictPath = "dictionary.txt";
  string breachPath = "";
  string approvedRepair = "";
  bool simulateAttacks = false;
  bool emitDetails = false;
  bool passwordFromStdin = false;
  string batchFilePath = "";

  for (int i = 1; i < argc; ++i) {
    string arg = argv[i];
    if (arg == "--simulate-attacks") {
      simulateAttacks = true;
    } else if (arg == "--emit-details") {
      emitDetails = true;
    } else if (arg == "--password-stdin") {
      passwordFromStdin = true;
    } else if (arg == "--batch-file" && i + 1 < argc) {
      batchFilePath = argv[++i];
    } else if (arg == "--stage" && i + 1 < argc) {
      stage = argv[++i];
    } else if (arg == "--policy" && i + 1 < argc) {
      policyPath = argv[++i];
    } else if (arg == "--out-dir" && i + 1 < argc) {
      outDir = argv[++i];
    } else if (arg == "--approve-repair" && i + 1 < argc) {
      approvedRepair = argv[++i];
    } else if (arg == "--telemetry") {
      showTelemetry = true;
    } else if (arg == "--password" && i + 1 < argc) {
      cliPassword = argv[++i];
    } else if (arg == "--dictionary" && i + 1 < argc) {
      dictPath = argv[++i];
    } else if (arg == "--breach-corpus" && i + 1 < argc) {
      breachPath = argv[++i];
    } else if (arg.rfind("--", 0) != 0 && policyPath.empty()) {
      policyPath = arg;
    }
  }

  if (passwordFromStdin && cliPassword.empty()) {
    if (getline(cin, cliPassword)) {
      if (!cliPassword.empty() && cliPassword.back() == '\r') {
        cliPassword.pop_back();
      }
    } else {
      cliPassword = "";
    }
  }

  // Direct attack simulation mode
  if (simulateAttacks) {
    if (!outDir.empty()) {
      string optPolicySource = policyPath.empty() ? "" : readAll(policyPath);
      writeAttackSimulationJson(outDir, optPolicySource, emitDetails);
      return 0;
    }
    cout << "=================================================================="
            "======================\n";
    cout << "  AGENTIC AI PASSWORD POLICY COMPILER (Version 3.0 Enterprise)\n";
    cout << "  Architecture: 7 Specialized AI Compiler Agents | Dual Security "
            "Gates | Telemetry Log\n";
    cout << "  Enhancement : Static RODATA Bloom Filter + Exact Verification + "
            "Leetspeak Analysis\n";
    cout << "=================================================================="
            "======================\n";
    AgenticOrchestrator orchestrator;
    orchestrator.runAttackSimulationBenchmark();
    return 0;
  }

  // Dictionary and breach path resolution
  const char *dataDirEnv = getenv("COMPILER_DATA_DIR");
  string envDataDir = (dataDirEnv && dataDirEnv[0] != '\0') ? string(dataDirEnv) : "";

  if (breachPath.empty()) {
    ifstream dbf("data/breach_corpus.txt");
    if (dbf.is_open())
      breachPath = "data/breach_corpus.txt";
    else {
      ifstream bf("breach_corpus.txt");
      if (bf.is_open())
        breachPath = "breach_corpus.txt";
      else {
        ifstream cbf("CODE/breach_corpus.txt");
        if (cbf.is_open())
          breachPath = "CODE/breach_corpus.txt";
        else if (!envDataDir.empty()) {
          string envBreach = envDataDir + "/breach_corpus.txt";
          ifstream ebf(envBreach.c_str());
          if (ebf.is_open())
            breachPath = envBreach;
        }
      }
    }
  }

  if (dictPath == "dictionary.txt") {
    ifstream ddf("data/dictionary.txt");
    if (ddf.is_open())
      dictPath = "data/dictionary.txt";
    else {
      ifstream df("dictionary.txt");
      if (!df.is_open()) {
        ifstream cdf("CODE/dictionary.txt");
        if (cdf.is_open())
          dictPath = "CODE/dictionary.txt";
        else if (!envDataDir.empty()) {
          string envDict = envDataDir + "/dictionary.txt";
          ifstream edf(envDict.c_str());
          if (edf.is_open())
            dictPath = envDict;
        }
      }
    }
  }

  if (policyPath.empty()) {
    cout << "Usage  : policy_compiler <policyfile> [options]\n";
    cout << "         policy_compiler --simulate-attacks\n";
    cout << "         policy_compiler --stage "
            "<guard|lex|parse|semantic|ir|codegen|test|audit> --policy <file> "
            "--out-dir <dir> [--approve-repair X]\n";
    cout << "Options:\n";
    cout << "  --simulate-attacks       Run automated PBL attack simulation "
            "suite & detection metrics\n";
    cout << "  --stage <name>           Execute single pipeline stage (guard, "
            "lex, parse, semantic, ir, codegen, test, audit)\n";
    cout << "  --policy <path>          Path to policy file\n";
    cout << "  --out-dir <path>         Output directory for stage artifacts\n";
    cout << "  --telemetry              Display full O-A-D-A-V agent telemetry "
            "event trail\n";
    cout << "  --password <pwd>         Directly evaluate candidate password "
            "non-interactively\n";
    cout << "  --dictionary <path>      Specify custom dictionary (default: "
            "dictionary.txt)\n";
    cout << "  --breach-corpus <path>   Specify optional breach corpus dataset "
            "(e.g. breach_corpus.txt)\n";
    cout << "  --approve-repair <X>     Pre-approve ambiguous repair candidate "
            "(e.g. A or B)\n";
    return 0;
  }

  ifstream chk(policyPath.c_str());
  if (!chk) {
    string fallbackTestPath = "tests/" + policyPath;
    ifstream chk2(fallbackTestPath.c_str());
    if (chk2) {
      policyPath = fallbackTestPath;
    } else {
      cout << "[ERROR] Cannot open policy file: " << policyPath << "\n";
      return 1;
    }
  }

  string policySource = readAll(policyPath);

  // Stage mode dispatch
  if (!stage.empty()) {
    if (outDir.empty()) {
      cerr << "[ERROR] --out-dir is required in stage mode\n";
      return 1;
    }
    return runStageMode(stage, policySource, outDir, approvedRepair, dictPath,
                        breachPath, emitDetails, cliPassword, batchFilePath);
  }

  // Default interactive / full-compilation pipeline mode
  cout << "===================================================================="
          "====================\n";
  cout << "  AGENTIC AI PASSWORD POLICY COMPILER (Version 3.0 Enterprise)\n";
  cout << "  Architecture: 7 Specialized AI Compiler Agents | Dual Security "
          "Gates | Telemetry Log\n";
  cout << "  Enhancement : Static RODATA Bloom Filter + Exact Verification + "
          "Leetspeak Analysis\n";
  cout << "===================================================================="
          "====================\n";

  // Initialize Agentic Orchestrator
  AgenticOrchestrator orchestrator;

  // Run full 7-Agent Compilation Pipeline with routed dictionary and breach
  // corpus paths
  string targetCppPath = "generated_validator.cpp";
  if (!outDir.empty()) {
    ensureDir(outDir);
    targetCppPath = outDir + "/generated_validator.cpp";
  }
  bool success =
      orchestrator.compilePolicy(policySource, targetCppPath,
                                 approvedRepair, dictPath, breachPath);

  if (showTelemetry) {
    orchestrator.renderTelemetryLog();
  }

  if (!success) {
    cout << "\n[HALT] Agentic compilation terminated due to security or "
            "constraint violations.\n";
    return 1;
  }

  // Password Evaluation Phase
  if (!cliPassword.empty()) {
    orchestrator.evaluatePassword(cliPassword, dictPath, breachPath);
    return 0;
  }

  // Interactive Password Evaluation Loop
  cout << "\n=================================================================="
          "======================\n";
  cout << "  INTERACTIVE EVALUATION LAB (Testing Candidate Passwords against "
          "Compiled Policy)\n";
  cout << "===================================================================="
          "====================\n";
  cout << "Enter candidate passwords to test against the policy (type "
          "'telemetry' for audit log, 'exit' to quit):\n";

  string inputLine;
  while (true) {
    cout << "\nEnter password to evaluate > ";
    if (!getline(cin, inputLine))
      break;
    if (inputLine.empty())
      continue;
    if (inputLine == "exit" || inputLine == "quit") {
      cout << "Exiting Agentic Compiler Platform. Goodbye!\n";
      break;
    }
    if (inputLine == "telemetry") {
      orchestrator.renderTelemetryLog();
      continue;
    }

    orchestrator.evaluatePassword(inputLine, dictPath, breachPath);
  }

  return 0;
}
