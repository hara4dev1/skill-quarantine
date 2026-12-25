"""Command-line interface for SkillQuarantine."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .report import render_diff_text, render_json, render_sarif, render_text
from .scanner import RULES, build_lock, diff_scans, load_lock, scan_path, verify_lock

FAIL_LEVEL = {"never": 99, "review": 1, "block": 2}
VERDICT_LEVEL = {"PASS": 0, "REVIEW": 1, "BLOCK": 2}


def _write_output(text: str, output: str | None) -> None:
    if output:
        Path(output).expanduser().write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


def _scan(args: argparse.Namespace) -> int:
    result = scan_path(args.path)
    rendered = {
        "text": render_text,
        "json": render_json,
        "sarif": render_sarif,
    }[args.format](result)
    _write_output(rendered, args.output)
    return 1 if VERDICT_LEVEL[result.verdict] >= FAIL_LEVEL[args.fail_on] else 0


def _diff(args: argparse.Namespace) -> int:
    diff = diff_scans(scan_path(args.old), scan_path(args.new))
    rendered = json.dumps(diff, indent=2, ensure_ascii=False) if args.format == "json" else render_diff_text(diff)
    _write_output(rendered, args.output)
    return 1 if diff["escalated"] and args.fail_on_escalation else 0


def _lock(args: argparse.Namespace) -> int:
    lock = build_lock(args.path)
    output = args.output or str(Path(args.path).expanduser() / "skill-quarantine.lock.json")
    Path(output).expanduser().write_text(
        json.dumps(lock, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"Wrote {output}")
    print(f"Tree SHA-256: {lock['tree_sha256']}")
    return 0


def _verify(args: argparse.Namespace) -> int:
    result = verify_lock(args.path, load_lock(args.lock))
    if args.format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif result["ok"]:
        print(f"OK: tree matches lock ({result['tree_sha256']})")
    else:
        print("MISMATCH: skill tree changed after locking")
        for label in ("added", "removed", "changed"):
            if result[label]:
                print(f"{label.capitalize()}: {', '.join(result[label])}")
    return 0 if result["ok"] else 1


def _rules(_args: argparse.Namespace) -> int:
    for rule in RULES:
        print(f"{rule.id}  {rule.severity:<8}  {rule.capability:<24}  {rule.title}")
    print("SQ011  high      bundled-code              Bundled executable, binary, or node_modules")
    print("SQ012  high      path-traversal            Symbolic link in skill package")
    print("SQ019  varies    audit-integrity           Incomplete or oversized audit target")
    print("SQ020  varies    audit-integrity           Missing or incomplete SKILL.md manifest")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-quarantine",
        description="Quarantine and audit third-party AI agent skills before installation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan a skill directory or file")
    scan.add_argument("path")
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--fail-on", choices=tuple(FAIL_LEVEL), default="block")
    scan.add_argument("--output", "-o")
    scan.set_defaults(func=_scan)

    diff = subparsers.add_parser("diff", help="compare capabilities between two skill versions")
    diff.add_argument("old")
    diff.add_argument("new")
    diff.add_argument("--format", choices=("text", "json"), default="text")
    diff.add_argument("--fail-on-escalation", action="store_true")
    diff.add_argument("--output", "-o")
    diff.set_defaults(func=_diff)

    lock = subparsers.add_parser("lock", help="write a deterministic SHA-256 tree manifest")
    lock.add_argument("path")
    lock.add_argument("--output", "-o")
    lock.set_defaults(func=_lock)

    verify = subparsers.add_parser("verify", help="verify a skill tree against a lock manifest")
    verify.add_argument("path")
    verify.add_argument("--lock", required=True)
    verify.add_argument("--format", choices=("text", "json"), default="text")
    verify.set_defaults(func=_verify)

    rules = subparsers.add_parser("rules", help="list built-in rules")
    rules.set_defaults(func=_rules)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"skill-quarantine: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
