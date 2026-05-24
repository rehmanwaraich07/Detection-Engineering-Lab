#!/usr/bin/env python3
from __future__ import annotations

import glob
import subprocess
import sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_KEYS = {"title", "id", "status", "description", "logsource", "detection", "level"}

def load_yaml(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)

def validate_structure(rule: dict, path: Path) -> list[str]:
    errors = []
    missing = REQUIRED_KEYS - set(rule.keys())
    if missing:
        errors.append(f"missing keys: {', '.join(sorted(missing))}")
    if not isinstance(rule.get("tags", []), list):
        errors.append("tags must be a list if present")
    if "falsepositives" not in rule or not rule["falsepositives"]:
        errors.append("falsepositives should be present and non-empty")
    if rule.get("status") not in {"experimental", "test", "stable", "deprecated"}:
        errors.append("status should be experimental/test/stable/deprecated")
    return errors

def sigma_check(path: Path) -> tuple[int, str]:
    cmd = ["sigma", "check", str(path)]
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr

def main() -> int:
    rules = sorted(ROOT.glob("rules/**/*.yml"))
    if not rules:
        print("No Sigma rules found.")
        return 1

    failed = False
    for rule_path in rules:
        try:
            rule = load_yaml(rule_path)
        except Exception as exc:
            print(f"[FAIL] {rule_path}: YAML parse error: {exc}")
            failed = True
            continue

        for err in validate_structure(rule, rule_path):
            print(f"[FAIL] {rule_path}: {err}")
            failed = True

        code, out = sigma_check(rule_path)
        if code != 0:
            print(f"[FAIL] {rule_path}: sigma check failed")
            print(out.strip())
            failed = True
        else:
            print(f"[OK] {rule_path}")

    return 1 if failed else 0

if __name__ == "__main__":
    raise SystemExit(main())
