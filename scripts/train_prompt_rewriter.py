# scripts/train_prompt_rewriter.py
"""
Stage 2 - Train Prompt Rewriter (FLAN-T5)
----------------------------------------

Input : data/rewriter_train.jsonl
Output: models/prompt_rewriter/

Run:
    python scripts/train_prompt_rewriter.py
"""

from __future__ import annotations

import os
import sys
import json
import random
from typing import Dict, Any, List

import numpy as np
import torch
from torch.utils.data import Dataset

from transformers import (
    AutoTokenizer,
    AutoModelForSeq2SeqLM,
    TrainingArguments,
    Trainer,
)

#  Add project root so imports work
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

DATA_FILE = os.path.join("data", "rewriter_train.jsonl")
MODEL_NAME = "google/flan-t5-small"
OUTPUT_DIR = os.path.join("models", "prompt_rewriter")

MAX_INPUT_LEN = 256
MAX_TARGET_LEN = 256
SEED = 42


def set_seed(seed: int = 42):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)


def read_jsonl(path: str) -> List[Dict[str, Any]]:
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


class RewriterDataset(Dataset):
    def __init__(self, rows: List[Dict[str, Any]], tokenizer):
        self.rows = rows
        self.tokenizer = tokenizer

    def __len__(self):
        return len(self.rows)

    def __getitem__(self, idx):
        item = self.rows[idx]
        src = item["input"]
        tgt = item["target"]

        inputs = self.tokenizer(
            src,
            max_length=MAX_INPUT_LEN,
            truncation=True,
            padding="max_length",
            return_tensors="pt",
        )

        # targets
        labels = self.tokenizer(
            tgt,
            max_length=MAX_TARGET_LEN,
            truncation=True,
            padding="max_length",
            return_tensors="pt",
        )

        # remove extra batch dim
        inputs = {k: v.squeeze(0) for k, v in inputs.items()}
        label_ids = labels["input_ids"].squeeze(0)

        # ignore padding tokens in loss
        label_ids[label_ids == self.tokenizer.pad_token_id] = -100
        inputs["labels"] = label_ids
        return inputs


def main():
    set_seed(SEED)

    if not os.path.exists(DATA_FILE):
        raise FileNotFoundError(
            f"❌ Missing: {DATA_FILE}\nRun: python scripts/build_rewriter_dataset.py first"
        )

    rows = read_jsonl(DATA_FILE)
    random.shuffle(rows)

    split = int(0.9 * len(rows))
    train_rows = rows[:split]
    val_rows = rows[split:]

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
    model = AutoModelForSeq2SeqLM.from_pretrained(MODEL_NAME)

    train_ds = RewriterDataset(train_rows, tokenizer)
    val_ds = RewriterDataset(val_rows, tokenizer)

    args = TrainingArguments(
        output_dir=OUTPUT_DIR,
        eval_strategy="epoch",
        save_strategy="epoch",
        learning_rate=3e-4,
        per_device_train_batch_size=4,
        per_device_eval_batch_size=4,
        num_train_epochs=5,
        weight_decay=0.01,
        logging_steps=10,
        load_best_model_at_end=True,
        save_total_limit=2,
        fp16=torch.cuda.is_available(),
        report_to="none",
        seed=SEED,
    )

    trainer = Trainer(
        model=model,
        args=args,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        tokenizer=tokenizer,
    )

    print("\n Training FLAN-T5 Prompt Rewriter...\n")
    trainer.train()

    print("\n Saving rewriter model...\n")
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    trainer.save_model(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)

    print(f" Saved to: {OUTPUT_DIR}")


if __name__ == "__main__":
    main()
