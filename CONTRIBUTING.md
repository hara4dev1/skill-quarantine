# Contributing

Thanks for helping make third-party agent skills safer to adopt.

## Good contributions

- A minimized fixture that demonstrates a false negative or false positive
- A new rule with a clear threat model and both risky and benign examples
- Better evidence, remediation advice, or capability classification
- Tests for CLI, SARIF, lock verification, and capability diffs
- Documentation that helps maintainers review findings without overstating
  what static analysis can prove

## Safety rules for fixtures

- Never include real credentials, tokens, private keys, wallet material, or
  personal data.
- Use `example.invalid` for network destinations.
- Fixtures must be inert text. Do not add working malware, credential theft,
  persistence, or exfiltration code.
- Explain the attack pattern in the issue or pull request without providing a
  ready-to-use malicious skill.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m skill_quarantine scan examples/safe-skill
PYTHONPATH=src python -m skill_quarantine scan examples/risky-skill --fail-on never
```

Keep the scanner offline and dependency-free unless a change has an exceptional
security justification. New rules should prefer precise evidence over broad
keyword matching.
