# scripts/build_rewriter_dataset.py
from __future__ import annotations
import os, json, sys
from typing import List, Dict, Any

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.vaccine_generator import generate_template_vaccine

INPUT_FILE = "data/risk_train.jsonl"
OUTPUT_FILE = "data/rewriter_train.jsonl"

def read_jsonl(path: str) -> List[Dict[str, Any]]:
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                rows.append(json.loads(line))
    return rows

def write_jsonl(path: str, rows: List[Dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

def make_input(prompt: str, risk_factors: List[str]) -> str:
    rf = ", ".join(risk_factors) if risk_factors else "none"
    return f"rewrite_prompt | risks: {rf} | prompt: {prompt}"

def main():
    data = read_jsonl(INPUT_FILE)
    out = []

    for row in data:
        prompt = row["prompt"]
        labels = row.get("labels", [])
        target = generate_template_vaccine(prompt, labels)

        out.append({
            "id": row.get("id"),
            "input": make_input(prompt, labels),
            "target": target.vaccinated_prompt
        })

    write_jsonl(OUTPUT_FILE, out)
    print("✅ Saved:", OUTPUT_FILE, "rows:", len(out))

if __name__ == "__main__":
    main()
