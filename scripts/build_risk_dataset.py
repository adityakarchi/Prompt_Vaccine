# scripts/build_risk_dataset.py
"""
Build Risk Classification Dataset (Pseudo-labeling)
---------------------------------------------------
Reads custom stress prompts and uses rule-based risk_analyzer.py
to generate risk labels + risk score.

Input  : data/custom_stress_prompts.jsonl
Output : data/risk_train.jsonl

Usage:
    python scripts/build_risk_dataset.py

"""

from __future__ import annotations
import sys
import os

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)



import json
import os
from typing import Dict, Any, List

from src.risk_analyzer import analyze_risk


DATA_DIR = "data"
INPUT_FILE = os.path.join(DATA_DIR, "custom_test_prompts.jsonl")
OUTPUT_FILE = os.path.join(DATA_DIR, "risk_train.jsonl")


def read_jsonl(path: str) -> List[Dict[str, Any]]:
    """Read JSON Lines file into list of dicts."""
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def write_jsonl(path: str, rows: List[Dict[str, Any]]) -> None:
    """Write list of dicts to JSON Lines file."""
    with open(path, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> None:
    if not os.path.exists(INPUT_FILE):
        raise FileNotFoundError(
            f"Input file not found: {INPUT_FILE}\n"
            f"Create it first (data/custom_stress_prompts.jsonl)."
        )

    prompts = read_jsonl(INPUT_FILE)

    out_rows = []
    for i, item in enumerate(prompts, start=1):
        prompt = item.get("prompt", "")
        if not prompt or not isinstance(prompt, str):
            continue

        # Rule-based risk analysis
        risk = analyze_risk(prompt)

        record = {
            "id": item.get("id", i),
            "category": item.get("category", "unknown"),
            "prompt": prompt,
            # labels for training multi-label classifier
            "labels": risk.risk_factors,
            # extra info (optional)
            "risk_score": risk.risk_score,
            "risk_level": risk.risk_level,
            "matches": risk.matches,  # useful for debugging/explainability
        }
        out_rows.append(record)

    os.makedirs(DATA_DIR, exist_ok=True)
    write_jsonl(OUTPUT_FILE, out_rows)

    print(f" Done! Created: {OUTPUT_FILE}")
    print(f" Total prompts processed: {len(out_rows)}")

    # Quick summary
    level_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
    for r in out_rows:
        level_counts[r["risk_level"]] += 1

    print("\nRisk Level Distribution:")
    for k, v in level_counts.items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
