export type CodeTokenKind =
  | 'plain'
  | 'keyword'
  | 'string'
  | 'comment'
  | 'number'
  | 'preprocessor';

export interface CodeToken {
  readonly kind: CodeTokenKind;
  readonly text: string;
}

export interface TokenizedLineResult {
  readonly tokens: readonly CodeToken[];
  readonly nextInBlockComment: boolean;
}

const CPP_KEYWORDS = new Set([
  'alignas',
  'alignof',
  'and',
  'asm',
  'auto',
  'bool',
  'break',
  'case',
  'catch',
  'char',
  'char16_t',
  'char32_t',
  'class',
  'const',
  'constexpr',
  'const_cast',
  'continue',
  'decltype',
  'default',
  'delete',
  'do',
  'double',
  'dynamic_cast',
  'else',
  'enum',
  'explicit',
  'export',
  'extern',
  'false',
  'float',
  'for',
  'friend',
  'goto',
  'if',
  'inline',
  'int',
  'int8_t',
  'int16_t',
  'int32_t',
  'int64_t',
  'long',
  'mutable',
  'namespace',
  'new',
  'noexcept',
  'nullptr',
  'operator',
  'or',
  'private',
  'protected',
  'public',
  'register',
  'reinterpret_cast',
  'return',
  'short',
  'signed',
  'sizeof',
  'size_t',
  'static',
  'static_assert',
  'static_cast',
  'std',
  'string',
  'string_view',
  'struct',
  'switch',
  'template',
  'this',
  'throw',
  'true',
  'try',
  'typedef',
  'typename',
  'uint8_t',
  'uint16_t',
  'uint32_t',
  'uint64_t',
  'union',
  'unsigned',
  'using',
  'vector',
  'virtual',
  'void',
  'volatile',
  'while',
]);

const JSON_KEYWORDS = new Set(['true', 'false', 'null']);

function pushToken(tokens: CodeToken[], kind: CodeTokenKind, text: string): void {
  if (!text) return;
  const last = tokens[tokens.length - 1];
  if (last && last.kind === kind) {
    tokens[tokens.length - 1] = { kind, text: last.text + text };
  } else {
    tokens.push({ kind, text });
  }
}

function isIdentStart(ch: string): boolean {
  return /[A-Za-z_]/.test(ch);
}

function isIdentPart(ch: string): boolean {
  return /[A-Za-z0-9_]/.test(ch);
}

function isDigit(ch: string): boolean {
  return ch >= '0' && ch <= '9';
}

function readQuotedLiteral(line: string, start: number, quoteChar: string): number {
  let i = start + 1;
  while (i < line.length) {
    const ch = line[i]!;
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === quoteChar) {
      return i + 1;
    }
    i += 1;
  }
  return line.length;
}

function tokenizeCppLine(line: string, inBlockComment: boolean): TokenizedLineResult {
  const tokens: CodeToken[] = [];
  let i = 0;
  let blockComment = inBlockComment;

  if (!blockComment) {
    const trimmedStart = line.search(/\S/);
    if (trimmedStart !== -1 && line[trimmedStart] === '#') {
      if (trimmedStart > 0) {
        pushToken(tokens, 'plain', line.slice(0, trimmedStart));
      }
      pushToken(tokens, 'preprocessor', line.slice(trimmedStart));
      return { tokens, nextInBlockComment: false };
    }
  }

  while (i < line.length) {
    if (blockComment) {
      const endIdx = line.indexOf('*/', i);
      if (endIdx === -1) {
        pushToken(tokens, 'comment', line.slice(i));
        return { tokens, nextInBlockComment: true };
      }
      pushToken(tokens, 'comment', line.slice(i, endIdx + 2));
      i = endIdx + 2;
      blockComment = false;
      continue;
    }

    const ch = line[i]!;
    const next = line[i + 1];

    if (ch === '/' && next === '/') {
      pushToken(tokens, 'comment', line.slice(i));
      break;
    }

    if (ch === '/' && next === '*') {
      const endIdx = line.indexOf('*/', i + 2);
      if (endIdx === -1) {
        pushToken(tokens, 'comment', line.slice(i));
        return { tokens, nextInBlockComment: true };
      }
      pushToken(tokens, 'comment', line.slice(i, endIdx + 2));
      i = endIdx + 2;
      continue;
    }

    if (ch === '"' || ch === "'") {
      const endIdx = readQuotedLiteral(line, i, ch);
      pushToken(tokens, 'string', line.slice(i, endIdx));
      i = endIdx;
      continue;
    }

    if (isDigit(ch)) {
      let j = i + 1;
      while (j < line.length && /[0-9a-fA-FxXuUlL.]/.test(line[j]!)) {
        j += 1;
      }
      pushToken(tokens, 'number', line.slice(i, j));
      i = j;
      continue;
    }

    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < line.length && isIdentPart(line[j]!)) {
        j += 1;
      }
      const word = line.slice(i, j);
      pushToken(tokens, CPP_KEYWORDS.has(word) ? 'keyword' : 'plain', word);
      i = j;
      continue;
    }

    pushToken(tokens, 'plain', ch);
    i += 1;
  }

  return { tokens, nextInBlockComment: blockComment };
}

function tokenizeJsonLine(line: string): TokenizedLineResult {
  const tokens: CodeToken[] = [];
  let i = 0;

  while (i < line.length) {
    const ch = line[i]!;
    if (ch === '"') {
      const endIdx = readQuotedLiteral(line, i, '"');
      pushToken(tokens, 'string', line.slice(i, endIdx));
      i = endIdx;
      continue;
    }
    if (ch === '-' || isDigit(ch)) {
      if (ch === '-' && !(i + 1 < line.length && isDigit(line[i + 1]!))) {
        pushToken(tokens, 'plain', ch);
        i += 1;
        continue;
      }
      let j = i + 1;
      while (j < line.length && /[0-9eE.+-]/.test(line[j]!)) {
        j += 1;
      }
      pushToken(tokens, 'number', line.slice(i, j));
      i = j;
      continue;
    }
    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < line.length && isIdentPart(line[j]!)) {
        j += 1;
      }
      const word = line.slice(i, j);
      pushToken(tokens, JSON_KEYWORDS.has(word) ? 'keyword' : 'plain', word);
      i = j;
      continue;
    }
    pushToken(tokens, 'plain', ch);
    i += 1;
  }

  return { tokens, nextInBlockComment: false };
}

export function tokenizeCodeLines(
  lines: readonly string[],
  language: 'cpp' | 'json',
): Array<readonly CodeToken[]> {
  let inBlockComment = false;
  return lines.map((line) => {
    const res =
      language === 'cpp'
        ? tokenizeCppLine(line, inBlockComment)
        : tokenizeJsonLine(line);
    inBlockComment = res.nextInBlockComment;
    return res.tokens;
  });
}

export function formatCodeByteSize(bytes: number | null | undefined): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) {
    return 'Not provided by engine';
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const kb = bytes / 1024;
  if (kb < 1024) {
    return `${kb.toFixed(1)} KB`;
  }
  return `${(kb / 1024).toFixed(2)} MB`;
}
