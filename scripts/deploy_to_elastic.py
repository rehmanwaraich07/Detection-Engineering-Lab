#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import requests
import yaml

def convert_sigma(rule_path: Path, backend: str, pipeline: str | None) -> str:
    cmd = ["sigma", "convert", "-t", backend]
    if pipeline:
        cmd += ["-p", pipeline]
    cmd.append(str(rule_path))
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"sigma convert failed for {rule_path.name}: {result.stderr.strip()}")
    return result.stdout.strip()

def load_rule(rule_path: Path) -> dict[str, Any]:
    with rule_path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, dict):
        raise ValueError(f"{rule_path} is not a valid Sigma rule")
    return data

def kibana_headers(api_key: str) -> dict[str, str]:
    return {
        "Authorization": f"ApiKey {api_key}",
        "kbn-xsrf": "true",
        "Content-Type": "application/json",
    }

def get_existing_rule(kibana_url: str, headers: dict[str, str], rule_id: str) -> dict[str, Any] | None:
    url = f"{kibana_url.rstrip('/')}/api/detection_engine/rules"
    resp = requests.get(url, headers=headers, params={"rule_id": rule_id}, timeout=30)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()

def build_payload(rule: dict[str, Any], query: str, backend: str) -> dict[str, Any]:
    title = rule["title"]
    rule_id = rule["id"]
    level = str(rule.get("level", "medium")).lower()
    severity_map = {
        "low": "low",
        "medium": "medium",
        "high": "high",
        "critical": "critical",
    }
    return {
        "name": title,
        "description": rule.get("description", ""),
        "rule_id": rule_id,
        "risk_score": {"low": 21, "medium": 47, "high": 73, "critical": 95}.get(level, 47),
        "severity": severity_map.get(level, "medium"),
        "type": "query",
        "language": "lucene" if backend in {"lucene", "elasticsearch"} else backend,
        "query": query,
        "index": ["limacharlie-events-*"],
        "enabled": True,
        "tags": rule.get("tags", []),
        "false_positives": rule.get("falsepositives", []),
        "from": "now-5m",
        "interval": "5m",
        "max_signals": 100,
        "actions": [],
        "author": [rule.get("author", "Detection Engineering Lab")],
        "references": rule.get("references", []),
        "version": int(rule.get("version", 1)),
    }

def upsert_rule(kibana_url: str, headers: dict[str, str], payload: dict[str, Any]) -> str:
    base = kibana_url.rstrip("/") + "/api/detection_engine/rules"
    existing = get_existing_rule(kibana_url, headers, payload["rule_id"])
    if existing:
        rule_kibana_id = existing["id"]
        resp = requests.put(f"{base}?id={rule_kibana_id}", headers=headers, json=payload, timeout=60)
        resp.raise_for_status()
        return "updated"
    resp = requests.post(base, headers=headers, json=payload, timeout=60)
    resp.raise_for_status()
    return "created"

def main() -> int:
    parser = argparse.ArgumentParser(description="Convert Sigma rules and upsert them into Elastic Security.")
    parser.add_argument("--rules", default="rules", help="Path to Sigma rules directory.")
    parser.add_argument("--backend", default=os.getenv("SIGMA_BACKEND", "lucene"), help="Sigma conversion backend.")
    parser.add_argument("--pipeline", default=os.getenv("SIGMA_PIPELINE", "ecs_windows"), help="Sigma pipeline.")
    args = parser.parse_args()

    kibana_url = os.environ["KIBANA_URL"]
    api_key = os.environ["KIBANA_API_KEY"]

    headers = kibana_headers(api_key)
    rules_dir = Path(args.rules)
    rule_files = sorted(rules_dir.rglob("*.yml"))

    if not rule_files:
        print(f"No Sigma rules found under {rules_dir}")
        return 1

    for rule_path in rule_files:
        rule = load_rule(rule_path)
        query = convert_sigma(rule_path, args.backend, args.pipeline)
        payload = build_payload(rule, query, args.backend)
        action = upsert_rule(kibana_url, headers, payload)
        print(f"[{action.upper()}] {payload['rule_id']} :: {payload['name']}")

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
