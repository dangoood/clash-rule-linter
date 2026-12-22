# clash-rule-linter

Static checks for Clash / Mihomo rule lists — catch the mistakes that
silently break routing before you reload the client.

Zero dependencies, Python 3.9+.

## What it checks

- Unknown rule types and rules with no target policy
- Invalid `IP-CIDR` / `IP-CIDR6` networks, version mismatches, and
  networks written with host bits set (e.g. `10.0.0.1/24`)
- Exact duplicate rules (the later copy can never match)
- `DOMAIN-SUFFIX` rules shadowed by an earlier, broader suffix
  (e.g. `DOMAIN-SUFFIX,mail.example.com` after `DOMAIN-SUFFIX,example.com`)
- A `MATCH`/`FINAL` rule that is not last — everything below it is dead
- A missing final rule (unmatched traffic falls back to client defaults)

Input can be a plain rule file (one rule per line) or a full
`config.yaml`; when a top-level `rules:` block is present, only that
block is linted.

## Usage

```bash
python3 clash_rule_linter.py rules.txt
cat config.yaml | python3 clash_rule_linter.py -
python3 clash_rule_linter.py --strict --json rules.txt
```

Exit code is `1` when any error is found, `0` when clean. Warnings
alone exit `0` unless `--strict` is given.

## Example

```text
$ python3 clash_rule_linter.py rules.txt
line 3: [warning] shadowed-suffix: mail.example.com is already covered by DOMAIN-SUFFIX,example.com on line 1
line 5: [error] dead-after-final: unreachable: a MATCH/FINAL rule on line 4 already catches everything
5 rules checked: 1 error(s), 1 warning(s)
```

## Tests

```bash
python3 test_linter.py
```
