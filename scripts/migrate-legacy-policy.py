#!/usr/bin/env python3
"""
Convert unambiguous legacy password-policy dialect lines to DSL 2.0.
Never invents syntax for ambiguous or unconvertible directives; prints those
to stderr with line numbers and reasons.

Usage:
  python scripts/migrate-legacy-policy.py [input_file] [--strict]
"""

import argparse
import re
import sys
from pathlib import Path
from typing import List, Tuple

DSL2_PATTERNS = [
    re.compile(r"^\s*minLength\s+\d+\s*$"),
    re.compile(r"^\s*maxLength\s+\d+\s*$"),
    re.compile(r"^\s*require\s+(uppercase|lowercase|digit|special)\s+\d+\s*$"),
    re.compile(r"^\s*forbid\s+(spaces|sequence\s+\d+|repeated\s+\d+)\s*$"),
    re.compile(r'^\s*blacklist\s+"([^"\\]|\\.)*"\s*$'),
    re.compile(r"^\s*strength\s+minimum\s+(weak|medium|strong|verystrong)\s*$"),
]

CLASS_ALIASES = {
    "uppercase": "uppercase",
    "upper": "uppercase",
    "lowercase": "lowercase",
    "lower": "lowercase",
    "digit": "digit",
    "digits": "digit",
    "special": "special",
    "specials": "special",
}

LEGACY_BOOL_CLASS = {
    "requireUpper": "uppercase",
    "require_upper": "uppercase",
    "requireLower": "lowercase",
    "require_lower": "lowercase",
    "requireDigit": "digit",
    "require_digit": "digit",
    "requireSpecial": "special",
    "require_special": "special",
}


def is_true_literal(val: str) -> bool:
    return val.lower() in {"true", "1", "yes"}


def is_false_literal(val: str) -> bool:
    return val.lower() in {"false", "0", "no"}


def migrate_policy_text(text: str) -> Tuple[List[str], List[Tuple[int, str, str]]]:
    """Return (converted_lines, [(line_num, raw_line, reason), ...])."""
    converted: List[str] = []
    unconvertible: List[Tuple[int, str, str]] = []

    for line_num, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            converted.append(raw)
            continue

        if any(pat.match(stripped) for pat in DSL2_PATTERNS):
            converted.append(stripped)
            continue

        # Legacy key=value / key:value or space-separated forms
        kv_match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?:[:=]\s*|\s+)([A-Za-z0-9_]+)\s*;?$", stripped)
        if kv_match:
            key, val = kv_match.group(1), kv_match.group(2)

            if key in {"minLength", "min_length"} and re.fullmatch(r"\d+", val):
                converted.append(f"minLength {val}")
                continue
            if key in {"maxLength", "max_length"} and re.fullmatch(r"\d+", val):
                converted.append(f"maxLength {val}")
                continue
            if key in {"max_sequence", "maxSequentialChars"} and re.fullmatch(r"\d+", val):
                converted.append(f"forbid sequence {val}")
                continue
            if key in {"max_repeated", "maxConsecutiveIdentical"} and re.fullmatch(r"\d+", val):
                converted.append(f"forbid repeated {val}")
                continue
            if key in LEGACY_BOOL_CLASS:
                cls = LEGACY_BOOL_CLASS[key]
                if is_true_literal(val):
                    converted.append(f"require {cls} 1")
                else:
                    unconvertible.append((line_num, raw, f"No DSL 2.0 syntax for disabling '{key} = {val}'"))
                continue
            if key == "noSpaces":
                if is_true_literal(val):
                    converted.append("forbid spaces")
                else:
                    unconvertible.append((line_num, raw, "No DSL 2.0 keyword to explicitly allow spaces ('noSpaces false')"))
                continue
            if key == "minStrength":
                low = val.lower()
                if low in {"weak", "medium", "strong", "verystrong"}:
                    converted.append(f"strength minimum {low}")
                else:
                    unconvertible.append((line_num, raw, f"Ambiguous strength tier '{val}' (DSL 2.0 accepts weak|medium|strong|verystrong)"))
                continue
            if key in {"forbid_dictionary", "min_entropy", "ban_repeats"}:
                unconvertible.append((line_num, raw, f"No unambiguous DSL 2.0 equivalent for '{key}'"))
                continue

        if stripped == "no_spaces":
            converted.append("forbid spaces")
            continue

        req_match = re.match(r"^require\s+([A-Za-z]+)\s+(\d+)\s*$", stripped)
        if req_match:
            raw_cls, count = req_match.group(1).lower(), req_match.group(2)
            if raw_cls in CLASS_ALIASES and int(count) >= 1:
                converted.append(f"require {CLASS_ALIASES[raw_cls]} {count}")
                continue
            unconvertible.append((line_num, raw, "Invalid or disabled 'require' count/category for DSL 2.0"))
            continue

        # Multi-item or array blacklist: blacklist "a", "b" or blacklist ["a", "b"]
        if stripped.startswith("blacklist"):
            items = re.findall(r'"((?:[^"\\]|\\.)*)"', stripped)
            if items and re.fullmatch(r'blacklist\s*(?:\[.*\]|(?:"(?:[^"\\]|\\.)*"\s*,?\s*)+)', stripped):
                for item in items:
                    converted.append(f'blacklist "{item}"')
                continue

        unconvertible.append((line_num, raw, "Unrecognized or ambiguous legacy directive"))

    return converted, unconvertible


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate unambiguous legacy policy lines to DSL 2.0.")
    parser.add_argument("input_file", nargs="?", help="Policy file path (reads stdin if omitted)")
    parser.add_argument("--strict", action="store_true", help="Exit with status 2 if any unconvertible line is found")
    args = parser.parse_args()

    text = Path(args.input_file).read_text(encoding="utf-8") if args.input_file else sys.stdin.read()
    converted, unconvertible = migrate_policy_text(text)

    for line in converted:
        print(line)

    for line_num, raw, reason in unconvertible:
        print(f"[UNCONVERTIBLE line {line_num}] {raw.strip()} -- {reason}", file=sys.stderr)

    if args.strict and unconvertible:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
