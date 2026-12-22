#!/usr/bin/env python3
"""Smoke tests for clash_rule_linter (stdlib only)."""
from clash_rule_linter import extract_rules, lint


def codes(text):
    return [(f.line, f.code) for f in lint(extract_rules(text))]


def main():
    clean = "DOMAIN-SUFFIX,example.com,DIRECT\nIP-CIDR,10.0.0.0/8,DIRECT\nMATCH,Proxy\n"
    assert codes(clean) == [], codes(clean)

    shadowed = "DOMAIN-SUFFIX,example.com,DIRECT\nDOMAIN-SUFFIX,mail.example.com,Proxy\nMATCH,Proxy\n"
    assert (2, "shadowed-suffix") in codes(shadowed)

    dead = "MATCH,Proxy\nDOMAIN,example.com,DIRECT\n"
    assert (2, "dead-after-final") in codes(dead)

    bad = "IP-CIDR,999.0.0.0/8,DIRECT\nWAT,example.com,DIRECT\nDOMAIN,example.com\n"
    found = codes(bad)
    assert (1, "bad-cidr") in found and (2, "unknown-type") in found
    assert (3, "missing-target") in found

    dup = "DOMAIN,a.com,DIRECT\nDOMAIN,a.com,DIRECT\nMATCH,Proxy\n"
    assert (2, "duplicate") in codes(dup)

    yaml = "port: 7890\nrules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\n  - MATCH,Proxy\ndns:\n  enable: true\n"
    assert codes(yaml) == [], codes(yaml)

    print("all tests passed")


if __name__ == "__main__":
    main()
