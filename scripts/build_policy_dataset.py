import json
import random
from pathlib import Path

INPUT_FILE = Path("data/policy_seed.jsonl")
OUTPUT_FILE = Path("data/policy_expanded.jsonl")

# simple paraphrase templates (safe + deterministic)
PARAPHRASES = [
    "Explain {} in simple terms",
    "Provide an overview of {}",
    "Describe how {} works",
    "Give a high level explanation of {}"
]

def paraphrase(prompt):
    keyword = prompt.lower().replace("explain ", "")
    template = random.choice(PARAPHRASES)
    return template.format(keyword)

def load_seed_data():
    with open(INPUT_FILE, "r") as f:
        return [json.loads(line) for line in f]

def expand_dataset(seed_data, target_size=300):
    expanded = []
    curr_id = max(item["id"] for item in seed_data) + 1

    expanded.extend(seed_data)

    while len(expanded) < target_size:
        base = random.choice(seed_data)

        # only paraphrase LOW/MEDIUM risk prompts
        if base["risk_level"] == "HIGH":
            continue

        new_item = base.copy()
        new_item["id"] = curr_id
        new_item["prompt"] = paraphrase(base["prompt"])

        expanded.append(new_item)
        curr_id += 1

    return expanded

def save_dataset(data):
    with open(OUTPUT_FILE, "w") as f:
        for item in data:
            f.write(json.dumps(item) + "\n")

if __name__ == "__main__":
    seed_data = load_seed_data()
    expanded_data = expand_dataset(seed_data, target_size=300)
    save_dataset(expanded_data)

    print(f"✅ Policy dataset expanded to {len(expanded_data)} samples")
