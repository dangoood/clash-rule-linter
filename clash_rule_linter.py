#!/usr/bin/env python3
"""clash-rule-linter: static checks for Clash / Mihomo rule lists.

Reads rules from a file (one rule per line, or a YAML-ish ``rules:`` block)
or stdin, and reports problems that silently break routing:

* unknown rule types and malformed fields
* invalid IP-CIDR / IP-CIDR6 networks
* exact duplicate rules (the later copy can never match)
* DOMAIN-SUFFIX rules shadowed by an earlier, broader suffix
* a MATCH/FINAL rule that is not last (everything below it is dead)
* rules with no target policy

Zero dependencies, Python 3.9+. Exit code 1 when any error is found,
0 when clean (warnings alone still exit 0 unless --strict is given).

Examples:
    python3 clash_rule_linter.py rules.txt
    cat config.yaml | python3 clash_rule_linter.py -
    python3 clash_rule_linter.py --strict --json rules.txt
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field

KNOWN_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX",
    "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "IP-ASN", "GEOIP", "GEOSITE",
    "SRC-IP-CIDR", "SRC-PORT", "DST-PORT", "IN-PORT", "IN-TYPE",
    "PROCESS-NAME", "PROCESS-PATH", "NETWORK", "RULE-SET", "AND", "OR",
    "NOT", "MATCH", "FINAL",
}
FINAL_TYPES = {"MATCH", "FINAL"}
CIDR_TYPES = {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_-]+\.)*[a-z0-9_-]+$", re.I)


@dataclass
class Finding:
    line: int
    level: str  # "error" | "warning"
    code: str
    message: str

    def render(self) -> str:
        return f"line {self.line}: [{self.level}] {self.code}: {self.message}"


@dataclass
class Rule:
    line: int
    raw: str
    parts: list[str] = field(default_factory=list)

    @property
    def kind(self) -> str:
        return self.parts[0].upper() if self.parts else ""

    @property
    def value(self) -> str:
        return self.parts[1] if len(self.parts) > 1 else ""

    @property
    def target(self) -> str:
        # MATCH,DIRECT has the target in slot 1; others in slot 2.
        if self.kind in FINAL_TYPES:
            return self.parts[1] if len(self.parts) > 1 else ""
        return self.parts[2] if len(self.parts) > 2 else ""


def extract_rules(text: str) -> list[Rule]:
    """Pull rule lines out of plain text or a YAML ``rules:`` block."""
    rules: list[Rule] = []
    in_rules_block = False
    saw_block = re.search(r"(?m)^rules\s*:", text) is not None
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if saw_block:
            if re.match(r"^rules\s*:", stripped):
                in_rules_block = True
                continue
            if in_rules_block and stripped and not raw_line[:1].isspace() \
                    and not stripped.startswith("-"):
                in_rules_block = False
            if not in_rules_block:
                continue
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("-"):
            stripped = stripped[1:].strip()
        stripped = stripped.strip("'\"")
        if "," not in stripped:
            continue
        rules.append(Rule(lineno, stripped, [p.strip() for p in stripped.split(",")]))
    return rules


def lint(rules: list[Rule]) -> list[Finding]:
    findings: list[Finding] = []
    seen: dict[str, int] = {}
    suffixes: list[tuple[str, int]] = []  # (suffix, line) already matched
    final_line: int | None = None

    for rule in rules:
        if final_line is not None:
            findings.append(Finding(rule.line, "error", "dead-after-final",
                f"unreachable: a MATCH/FINAL rule on line {final_line} already catches everything"))
            continue

        if rule.kind not in KNOWN_TYPES:
            findings.append(Finding(rule.line, "error", "unknown-type",
                f"unknown rule type {rule.parts[0]!r}"))
            continue

        if not rule.target:
            findings.append(Finding(rule.line, "error", "missing-target",
                f"{rule.kind} rule has no target policy"))

        if rule.kind in CIDR_TYPES and rule.value:
            try:
                net = ipaddress.ip_network(rule.value, strict=False)
                if rule.kind == "IP-CIDR6" and net.version != 6:
                    findings.append(Finding(rule.line, "error", "cidr-version",
                        f"IP-CIDR6 expects an IPv6 network, got {rule.value!r}"))
                if rule.kind == "IP-CIDR" and net.version != 4:
                    findings.append(Finding(rule.line, "warning", "cidr-version",
                        f"IP-CIDR with an IPv6 network; use IP-CIDR6 for {rule.value!r}"))
                if str(net) != rule.value:
                    findings.append(Finding(rule.line, "warning", "cidr-not-normalized",
                        f"{rule.value!r} has host bits set; network is {net}"))
            except ValueError:
                findings.append(Finding(rule.line, "error", "bad-cidr",
                    f"invalid network {rule.value!r}"))

        if rule.kind in ("DOMAIN", "DOMAIN-SUFFIX") and rule.value:
            if not DOMAIN_RE.match(rule.value.lstrip(".")):
                findings.append(Finding(rule.line, "warning", "odd-domain",
                    f"suspicious domain value {rule.value!r}"))

        if rule.kind == "DOMAIN-SUFFIX" and rule.value:
            value = rule.value.lower().lstrip(".")
            for earlier, earlier_line in suffixes:
                if value == earlier or value.endswith("." + earlier):
                    findings.append(Finding(rule.line, "warning", "shadowed-suffix",
                        f"{value} is already covered by DOMAIN-SUFFIX,{earlier} on line {earlier_line}"))
                    break
            else:
                suffixes.append((value, rule.line))

        key = ",".join(p.upper() if i == 0 else p for i, p in enumerate(rule.parts))
        if key in seen:
            findings.append(Finding(rule.line, "warning", "duplicate",
                f"exact duplicate of line {seen[key]}"))
        else:
            seen[key] = rule.line

        if rule.kind in FINAL_TYPES:
            final_line = rule.line

    if rules and final_line is None:
        findings.append(Finding(rules[-1].line, "warning", "no-final",
            "no MATCH/FINAL rule; unmatched traffic falls back to the client default"))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", nargs="?", default="-",
                        help="rule file or config.yaml ('-' reads stdin)")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--strict", action="store_true",
                        help="exit 1 on warnings too")
    args = parser.parse_args(argv)

    text = sys.stdin.read() if args.path == "-" else open(
        args.path, encoding="utf-8").read()
    rules = extract_rules(text)
    findings = lint(rules)
    errors = sum(1 for f in findings if f.level == "error")
    warnings = len(findings) - errors

    if args.json:
        print(json.dumps({
            "rules": len(rules), "errors": errors, "warnings": warnings,
            "findings": [vars(f) for f in findings],
        }, ensure_ascii=False, indent=2))
    else:
        for finding in findings:
            print(finding.render())
        print(f"{len(rules)} rules checked: {errors} error(s), {warnings} warning(s)")
    if errors or (args.strict and warnings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
