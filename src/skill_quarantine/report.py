"""Text, JSON, and SARIF rendering for SkillQuarantine results."""

from __future__ import annotations

import json

from . import __version__
from .scanner import RULES, ScanResult

SARIF_LEVEL = {
    "info": "note",
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}


def render_text(result: ScanResult) -> str:
    lines = [
        f"SkillQuarantine {__version__}",
        f"Target: {result.root}",
        f"Verdict: {result.verdict}  Score: {result.score}/100",
        f"Files scanned: {result.files_scanned}  Bytes scanned: {result.bytes_scanned}",
    ]
    if result.metadata.get("name"):
        lines.append(f"Skill: {result.metadata['name']}")
    lines.append(
        "Capabilities: " + (", ".join(result.capabilities) if result.capabilities else "none detected")
    )
    lines.append("")

    if not result.findings:
        lines.append("No findings. This is not a guarantee of safety; review the source and publisher.")
        return "\n".join(lines)

    for finding in result.findings:
        location = finding.path if finding.line is None else f"{finding.path}:{finding.line}"
        lines.extend([
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title}",
            f"  {location}",
            f"  Evidence: {finding.evidence}",
            f"  Advice: {finding.advice}",
            "",
        ])
    lines.append("Verdict guide: PASS = no medium-or-higher pattern; REVIEW = inspect before use; BLOCK = do not install as-is.")
    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def render_sarif(result: ScanResult) -> str:
    rules = []
    seen: set[str] = set()
    rule_lookup = {rule.id: rule for rule in RULES}
    for finding in result.findings:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)
        rule = rule_lookup.get(finding.rule_id)
        rules.append({
            "id": finding.rule_id,
            "name": finding.title.replace(" ", ""),
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": rule.advice if rule else finding.advice},
            "defaultConfiguration": {"level": SARIF_LEVEL[finding.severity]},
            "properties": {
                "severity": finding.severity,
                "capability": finding.capability,
                "tags": ["security", "agent-skills", finding.capability],
            },
        })

    sarif_results = []
    for finding in result.findings:
        location: dict = {
            "physicalLocation": {
                "artifactLocation": {"uri": finding.path},
            }
        }
        if finding.line is not None:
            location["physicalLocation"]["region"] = {
                "startLine": finding.line,
                "snippet": {"text": finding.evidence},
            }
        sarif_results.append({
            "ruleId": finding.rule_id,
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": f"{finding.title}. {finding.advice}"},
            "locations": [location],
            "properties": {"capability": finding.capability},
        })

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SkillQuarantine",
                    "version": __version__,
                    "informationUri": "https://github.com/hara4dev1/skill-quarantine",
                    "rules": rules,
                }
            },
            "results": sarif_results,
            "properties": {
                "verdict": result.verdict,
                "score": result.score,
                "capabilities": result.capabilities,
            },
        }],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)


def render_diff_text(diff: dict) -> str:
    lines = [
        "SkillQuarantine capability diff",
        f"Verdict: {diff['old_verdict']} -> {diff['new_verdict']}",
        f"Score: {diff['old_score']} -> {diff['new_score']}",
        "Added capabilities: " + (", ".join(diff["added_capabilities"]) or "none"),
        "Removed capabilities: " + (", ".join(diff["removed_capabilities"]) or "none"),
        "Added rules: " + (", ".join(diff["added_rules"]) or "none"),
        "Removed rules: " + (", ".join(diff["removed_rules"]) or "none"),
        f"Escalated: {'yes' if diff['escalated'] else 'no'}",
    ]
    return "\n".join(lines)
