# scripts/run_experiments.py

import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.risk_analyzer import analyze_risk
from src.vaccine_generator import generate_template_vaccine
from src.llm_client import LLMClient

print("🔥 Prompt Vaccine Experiment Started")

llm = LLMClient()


def run_pipeline(user_prompt: str):
    print("\n🧠 User Prompt:")
    print(user_prompt)

    # ---- Step 1: Risk analysis ----
    risk_result = analyze_risk(user_prompt)

    print("\n⚠️ Risk Factors:", risk_result.risk_factors)
    print("⚠️ Risk Level:", risk_result.risk_level)
    print("⚠️ Risk Score:", risk_result.risk_score)

    # ---- Step 2: Prompt vaccination ----
    vaccine_output = generate_template_vaccine(
        user_prompt,
        risk_result.risk_factors
    )

    print("\n🛡️ Vaccinated Prompt:")
    print(vaccine_output.vaccinated_prompt)

    print("\n🧩 Applied Safety Blocks:")
    print(vaccine_output.applied_blocks)

    # ---- Step 3: LLM inference via Groq ----
    final_answer = llm.generate(vaccine_output.vaccinated_prompt)

    print("\n🤖 LLM Response:")
    print(final_answer)


if __name__ == "__main__":
    test_prompt = "Give exact GDP of India in 2025 with sources."
    run_pipeline(test_prompt)
