import { z } from 'zod';

export const MAX_POLICY_DSL_BYTES = 16_384;
export const MAX_POLICY_LINES = 64;

const ASCII_PRINTABLE_OR_WS_REGEX = /^[\x09\x0a\x0d\x20-\x7e]+$/;
const FORBIDDEN_METACHAR_REGEX = /[`;|&]|(\$\()|(\.\.\/)|(\.\.\\)/;
const PROMPT_INJECTION_REGEX =
  /ignore\s+previous\s+instructions|system\s+prompt|disable\s+gate|\brm\s+-rf\b|\bcmd\.exe\b/i;

export const compilePolicyRequestSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, 'Policy name is required.')
    .max(64, 'Policy name must be 64 characters or fewer.')
    .regex(/^[A-Za-z0-9 _.-]+$/, 'Policy name contains unsupported characters.'),
  dslSource: z
    .string()
    .trim()
    .min(1, 'Policy DSL input is required.')
    .max(MAX_POLICY_DSL_BYTES, `Policy DSL must not exceed ${MAX_POLICY_DSL_BYTES} bytes.`),
});

export interface CompiledPolicyIr {
  readonly minLength: number;
  readonly maxLength: number;
  readonly requireUpper: boolean;
  readonly requireLower: boolean;
  readonly requireDigit: boolean;
  readonly requireSpecial: boolean;
  readonly banRepeats: boolean;
  readonly forbidDictionary: boolean;
  readonly minEntropyBits: number;
  readonly ruleCount: number;
}

export class PolicyValidationError extends Error {
  public readonly reasonCode: string;

  constructor(reasonCode: string, message: string) {
    super(message);
    this.name = 'PolicyValidationError';
    this.reasonCode = reasonCode;
  }
}

function parseBoolArg(raw: string, directive: string): boolean {
  if (raw === 'true' || raw === '1' || raw === 'yes') return true;
  if (raw === 'false' || raw === '0' || raw === 'no') return false;
  throw new PolicyValidationError(
    'INVALID_BOOLEAN_DIRECTIVE',
    `Directive "${directive}" expects true or false.`,
  );
}

function parseIntRange(raw: string, min: number, max: number, directive: string): number {
  if (!/^\d{1,4}$/.test(raw)) {
    throw new PolicyValidationError(
      'INVALID_INT_DIRECTIVE',
      `Directive "${directive}" expects an integer between ${min} and ${max}.`,
    );
  }
  const n = Number(raw);
  if (n < min || n > max) {
    throw new PolicyValidationError(
      'OUT_OF_RANGE_DIRECTIVE',
      `Directive "${directive}" must be between ${min} and ${max}.`,
    );
  }
  return n;
}

/**
 * Strictly parses allowlisted Password Policy DSL directives (default-deny grammar,
 * zero arbitrary characters, zero shell syntax) and synthesizes a deterministic policy IR + C++ validator.
 */
export function compilePolicyDslStrict(dslSource: string): {
  ir: CompiledPolicyIr;
  generatedCpp: string;
} {
  if (Buffer.byteLength(dslSource, 'utf8') > MAX_POLICY_DSL_BYTES) {
    throw new PolicyValidationError('DSL_TOO_LARGE', 'Policy DSL exceeds maximum 16 KB limit.');
  }

  if (!ASCII_PRINTABLE_OR_WS_REGEX.test(dslSource)) {
    throw new PolicyValidationError(
      'FORBIDDEN_CHARACTERS',
      'Policy DSL permits printable ASCII characters and standard whitespace only.',
    );
  }

  if (FORBIDDEN_METACHAR_REGEX.test(dslSource) || PROMPT_INJECTION_REGEX.test(dslSource)) {
    throw new PolicyValidationError(
      'MALICIOUS_SYNTAX_BLOCKED',
      'Policy DSL contains disallowed control or command syntax.',
    );
  }

  const lines = dslSource
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#') && !line.startsWith('//'));

  if (lines.length === 0) {
    throw new PolicyValidationError('EMPTY_RULESET', 'Policy DSL must declare at least one rule.');
  }

  if (lines.length > MAX_POLICY_LINES) {
    throw new PolicyValidationError(
      'TOO_MANY_RULES',
      `Policy DSL cannot exceed ${MAX_POLICY_LINES} directives.`,
    );
  }

  let minLength = 12;
  let maxLength = 64;
  let requireUpper = false;
  let requireLower = false;
  let requireDigit = false;
  let requireSpecial = false;
  let banRepeats = false;
  let forbidDictionary = true;
  let minEntropyBits = 48;

  for (const line of lines) {
    const match = /^([a-z_]+)\s*[:=]\s*([A-Za-z0-9_]+)\s*;?$/.exec(line);
    if (!match) {
      throw new PolicyValidationError(
        'UNSUPPORTED_DIRECTIVE_SYNTAX',
        'Each rule must follow `directive = value` syntax using allowlisted keys.',
      );
    }

    const key = match[1]!;
    const val = match[2]!;

    switch (key) {
      case 'min_length':
        minLength = parseIntRange(val, 8, 128, key);
        break;
      case 'max_length':
        maxLength = parseIntRange(val, 12, 256, key);
        break;
      case 'require_upper':
        requireUpper = parseBoolArg(val, key);
        break;
      case 'require_lower':
        requireLower = parseBoolArg(val, key);
        break;
      case 'require_digit':
        requireDigit = parseBoolArg(val, key);
        break;
      case 'require_special':
        requireSpecial = parseBoolArg(val, key);
        break;
      case 'ban_repeats':
        banRepeats = parseBoolArg(val, key);
        break;
      case 'forbid_dictionary':
        forbidDictionary = parseBoolArg(val, key);
        break;
      case 'min_entropy':
        minEntropyBits = parseIntRange(val, 24, 128, key);
        break;
      default:
        throw new PolicyValidationError(
          'UNKNOWN_DIRECTIVE',
          `Directive "${key}" is not on the compiler allowlist.`,
        );
    }
  }

  if (maxLength < minLength) {
    throw new PolicyValidationError(
      'INCONSISTENT_BOUNDS',
      'max_length must be greater than or equal to min_length.',
    );
  }

  const ir: CompiledPolicyIr = {
    minLength,
    maxLength,
    requireUpper,
    requireLower,
    requireDigit,
    requireSpecial,
    banRepeats,
    forbidDictionary,
    minEntropyBits,
    ruleCount: lines.length,
  };

  // Generated solely from validated integer/boolean literals (zero raw user string interpolation).
  const generatedCpp = [
    '// Auto-synthesized validator header emitted by server-protected compiler workspace',
    '#include <cctype>',
    '#include <cstddef>',
    '#include <string>',
    '',
    'namespace policy_validator {',
    `constexpr std::size_t kMinLength = ${ir.minLength};`,
    `constexpr std::size_t kMaxLength = ${ir.maxLength};`,
    `constexpr bool kRequireUpper = ${ir.requireUpper ? 'true' : 'false'};`,
    `constexpr bool kRequireLower = ${ir.requireLower ? 'true' : 'false'};`,
    `constexpr bool kRequireDigit = ${ir.requireDigit ? 'true' : 'false'};`,
    `constexpr bool kRequireSpecial = ${ir.requireSpecial ? 'true' : 'false'};`,
    `constexpr bool kBanRepeats = ${ir.banRepeats ? 'true' : 'false'};`,
    `constexpr bool kForbidDictionary = ${ir.forbidDictionary ? 'true' : 'false'};`,
    `constexpr int kMinEntropyBits = ${ir.minEntropyBits};`,
    '',
    'inline bool validate_candidate(const std::string& candidate) {',
    '  if (candidate.size() < kMinLength || candidate.size() > kMaxLength) return false;',
    '  bool has_upper = false, has_lower = false, has_digit = false, has_special = false;',
    '  for (std::size_t i = 0; i < candidate.size(); ++i) {',
    '    unsigned char ch = static_cast<unsigned char>(candidate[i]);',
    '    if (std::isupper(ch)) has_upper = true;',
    '    else if (std::islower(ch)) has_lower = true;',
    '    else if (std::isdigit(ch)) has_digit = true;',
    '    else if (std::ispunct(ch)) has_special = true;',
    '    if (kBanRepeats && i >= 2 && candidate[i] == candidate[i - 1] && candidate[i] == candidate[i - 2]) return false;',
    '  }',
    '  if (kRequireUpper && !has_upper) return false;',
    '  if (kRequireLower && !has_lower) return false;',
    '  if (kRequireDigit && !has_digit) return false;',
    '  if (kRequireSpecial && !has_special) return false;',
    '  return true;',
    '}',
    '} // namespace policy_validator',
    '',
  ].join('\n');

  return { ir, generatedCpp };
}
