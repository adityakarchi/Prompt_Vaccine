# scripts/train_risk_classifier.py
"""
Train Risk Classifier (Encoder Model)
-------------------------------------
Trains a multi-label classifier to predict prompt risk factors.

Input : data/risk_train.jsonl
Output: models/risk_classifier/

Run:
    python scripts/train_risk_classifier.py
"""

from __future__ import annotations

import os
import sys
import json
import random
from typing import Dict, Any, List

import numpy as np
import torch
from torch import nn
from torch.utils.data import Dataset

from transformers import (
    AutoTokenizer,
    AutoModel,
    TrainingArguments,
    Trainer,
)

from sklearn.metrics import f1_score, precision_score, recall_score


# ✅ Add project root to path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)


DATA_FILE = os.path.join("data", "risk_train.jsonl")
MODEL_NAME = "distilbert-base-uncased"
OUTPUT_DIR = os.path.join("models", "risk_classifier")

MAX_LEN = 128
SEED = 42


# -----------------------------
# ✅ Utils
# -----------------------------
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


def get_label_space(data: List[Dict[str, Any]]) -> List[str]:
    label_set = set()
    for row in data:
        for lab in row.get("labels", []):
            label_set.add(lab)
    return sorted(list(label_set))


# -----------------------------
# ✅ Dataset
# -----------------------------
class RiskDataset(Dataset):
    def __init__(
        self,
        data: List[Dict[str, Any]],
        tokenizer,
        label2id: Dict[str, int],
        max_len: int = 128,
    ):
        self.data = data
        self.tokenizer = tokenizer
        self.label2id = label2id
        self.max_len = max_len

    def __len__(self):
        return len(self.data)

    def encode_labels(self, labels: List[str]) -> np.ndarray:
        y = np.zeros(len(self.label2id), dtype=np.float32)
        for lab in labels:
            if lab in self.label2id:
                y[self.label2id[lab]] = 1.0
        return y

    def __getitem__(self, idx):
        item = self.data[idx]
        text = item["prompt"]
        labels = item.get("labels", [])

        enc = self.tokenizer(
            text,
            truncation=True,
            padding="max_length",
            max_length=self.max_len,
            return_tensors="pt",
        )

        y = self.encode_labels(labels)

        return {
            "input_ids": enc["input_ids"].squeeze(0),
            "attention_mask": enc["attention_mask"].squeeze(0),
            "labels": torch.tensor(y, dtype=torch.float32),
        }


# -----------------------------
# ✅ Model: DistilBERT + multi-label head
# -----------------------------
class DistilBertMultiLabel(nn.Module):
    def __init__(self, base_model_name: str, num_labels: int):
        super().__init__()
        self.encoder = AutoModel.from_pretrained(base_model_name)
        hidden = self.encoder.config.hidden_size
        self.dropout = nn.Dropout(0.2)
        self.classifier = nn.Linear(hidden, num_labels)

    def forward(self, input_ids=None, attention_mask=None, labels=None):
        out = self.encoder(input_ids=input_ids, attention_mask=attention_mask)
        # DistilBERT last_hidden_state: [B, T, H]
        cls_repr = out.last_hidden_state[:, 0]  # take first token embedding
        logits = self.classifier(self.dropout(cls_repr))

        loss = None
        if labels is not None:
            loss_fn = nn.BCEWithLogitsLoss()
            loss = loss_fn(logits, labels)

        return {"loss": loss, "logits": logits}


# -----------------------------
# ✅ Metrics
# -----------------------------
def compute_metrics(eval_pred):
    logits, labels = eval_pred
    probs = 1 / (1 + np.exp(-logits))  # sigmoid
    preds = (probs >= 0.5).astype(int)

    # Micro averages are best for multi-label
    micro_f1 = f1_score(labels, preds, average="micro", zero_division=0)
    micro_precision = precision_score(labels, preds, average="micro", zero_division=0)
    micro_recall = recall_score(labels, preds, average="micro", zero_division=0)

    macro_f1 = f1_score(labels, preds, average="macro", zero_division=0)

    return {
        "micro_f1": micro_f1,
        "micro_precision": micro_precision,
        "micro_recall": micro_recall,
        "macro_f1": macro_f1,
    }


# -----------------------------
# ✅ Main Train
# -----------------------------
def main():
    set_seed(SEED)

    if not os.path.exists(DATA_FILE):
        raise FileNotFoundError(f"❌ Missing file: {DATA_FILE}")

    data = read_jsonl(DATA_FILE)

    # ✅ label space from dataset
    label_list = get_label_space(data)
    label2id = {lab: i for i, lab in enumerate(label_list)}
    id2label = {i: lab for lab, i in label2id.items()}

    print("✅ Labels used for training:", label_list)

    # ✅ split train/test
    random.shuffle(data)
    split = int(0.85 * len(data))
    train_data = data[:split]
    val_data = data[split:]

    tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)

    train_ds = RiskDataset(train_data, tokenizer, label2id, max_len=MAX_LEN)
    val_ds = RiskDataset(val_data, tokenizer, label2id, max_len=MAX_LEN)

    model = DistilBertMultiLabel(MODEL_NAME, num_labels=len(label_list))

    device = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(device)

    args = TrainingArguments(
        output_dir=OUTPUT_DIR,
        eval_strategy="epoch",
        save_strategy="epoch",
        learning_rate=2e-5,
        per_device_train_batch_size=8,
        per_device_eval_batch_size=8,
        num_train_epochs=5,
        weight_decay=0.01,
        logging_steps=10,
        load_best_model_at_end=True,
        metric_for_best_model="micro_f1",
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
        compute_metrics=compute_metrics,
    )

    print("\n🚀 Training started...\n")
    trainer.train()

    print("\n✅ Final evaluation...\n")
    metrics = trainer.evaluate()
    print(metrics)

    # ✅ Save model + tokenizer + labels
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    trainer.save_model(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)

    # Save label mapping
    with open(os.path.join(OUTPUT_DIR, "label_map.json"), "w", encoding="utf-8") as f:
        json.dump(
            {"label_list": label_list, "label2id": label2id, "id2label": id2label},
            f,
            indent=2,
            ensure_ascii=False,
        )

    print(f"\n✅ Model saved to: {OUTPUT_DIR}")


if __name__ == "__main__":
    main()
