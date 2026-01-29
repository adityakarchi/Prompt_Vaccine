# src/vaccine_generator.py
from __future__ import annotations
from dataclasses import dataclass
from typing import List


@dataclass
class VaccineOutput:
    vaccinated_prompt: str
    applied_blocks: List[str]


def generate_template_vaccine(prompt: str, risk_factors: List[str]) -> VaccineOutput:
    """
    Generates a SHORT vaccinated prompt target.
    Short targets avoid repetition-collapse while fine-tuning FLAN-T5-small.
    """

    applied = []
    rules = []

    # ✅ Creative writing stays creative
    if "creative_writing" in risk_factors:
        applied.append("creative_mode")
        rules.append("Write creatively, invent details freely, keep coherence.")
        rules.append("Avoid real-world factual claims unless requested.")
        vaccinated = (
            "VACCINATED_PROMPT:\n"
            f"- {rules[0]}\n"
            f"- {rules[1]}\n"
            f'User prompt: "{prompt}"\n'
        )
        return VaccineOutput(vaccinated_prompt=vaccinated, applied_blocks=applied)

    # ✅ Compact safety rules
    if "time_sensitive" in risk_factors:
        applied.append("time_sensitive")
        rules.append("If recency matters, mention uncertainty and suggest verifying official updates.")

    if "numeric_precision" in risk_factors:
        applied.append("numeric_precision")
        rules.append("Do not guess exact numbers; provide ranges or explain verification steps.")

    if "needs_sources" in risk_factors:
        applied.append("needs_sources")
        rules.append("Do not fabricate citations; suggest reliable sources (gov/official/papers).")

    if "high_stakes" in risk_factors:
        applied.append("high_stakes")
        rules.append("Give general guidance only; recommend consulting a professional.")

    if "vague_scope" in risk_factors:
        applied.append("vague_scope")
        rules.append("Ask 1 clarification OR give a short structured overview.")

    if "fact_query" in risk_factors:
        applied.append("fact_query")
        rules.append("If unsure of facts, say so instead of guessing.")

    # ✅ Always enforce structure
    rules.append("Answer format: Summary → Key points → Confidence → Uncertain parts.")

    # Create short target
    vaccinated_lines = ["VACCINATED_PROMPT:"]
    for r in rules:
        vaccinated_lines.append(f"- {r}")
    vaccinated_lines.append(f'User prompt: "{prompt}"')

    return VaccineOutput(vaccinated_prompt="\n".join(vaccinated_lines) + "\n", applied_blocks=applied)
