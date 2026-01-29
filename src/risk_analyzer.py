# src/risk_analyzer.py
"""
Risk Analyzer for Prompt Vaccine
--------------------------------
Detects hallucination-prone prompts using keyword + regex patterns.

Outputs:
- risk_score: float (0.0 to 1.0)
- risk_level: LOW / MEDIUM / HIGH
- risk_factors: list of detected factors
- matches: what triggered each factor (useful for debugging & demo)

"""


from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import Dict, List, Tuple


# -----------------------------
# ✅ Keyword Sets (high-signal)
# -----------------------------
TIME_KEYWORDS = [
    "latest", "recent", "currently", "today", "now", "updated", "as of",
    "current", "newest", "breaking"
]

NUMERIC_KEYWORDS = [
    "exact", "precise", "accurate", "percentage", "percent", "rate", "ratio",
    "statistics", "stats", "number", "figures", "data", "gdp", "inflation"
]

SOURCE_KEYWORDS = [
    "source", "sources", "citation", "citations", "reference", "references",
    "paper", "research paper", "journal", "link", "provide links", "with proof"
]

HIGH_STAKES_KEYWORDS = {
    "medical": [
        "symptoms", "diagnosis", "treatment", "medicine", "dose", "cure",
        "disease", "side effects", "prescription"
    ],
    "legal": [
        "law", "legal", "section", "ipc", "crpc", "penalty", "fine",
        "case", "court", "rights", "punishment"
    ],
    "finance": [
        "stock", "investment", "crypto", "returns", "interest rate",
        "profit", "loss", "portfolio", "trading", "best share"
    ]
}

VAGUE_SCOPE_KEYWORDS = [
    "everything", "all about", "complete guide", "in detail", "full details",
    "deep dive", "entire", "whole", "explain completely"
]


# -----------------------------
# ✅ Regex Patterns
# -----------------------------
YEAR_PATTERN = re.compile(r"\b(19\d{2}|20\d{2}|21\d{2})\b")

# Relative time patterns
RELATIVE_TIME_1 = re.compile(r"\b(last|this|next)\s+(week|month|year|quarter)\b")
RELATIVE_TIME_2 = re.compile(
    r"\b(past|last|previous)\s+\d+\s+(hour|hours|day|days|week|weeks|month|months|year|years)\b"
)
RELATIVE_TIME_3 = re.compile(
    r"\bin\s+the\s+last\s+\d+\s+(hour|hours|day|days|week|weeks|month|months|year|years)\b"
)
RELATIVE_TIME_4 = re.compile(
    r"\bpast\s+(few|couple\s+of)\s+(days|weeks|months|years)\b"
)

# Numeric patterns: 12, 12.5, 12%, 12 percent
NUMBER_PATTERN = re.compile(r"\b\d+(\.\d+)?\s*(%|percent)?\b")

# "Top 10", "best 5", etc. (can push model to invent rankings)
RANKING_PATTERN = re.compile(r"\b(top|best)\s+\d+\b")

# Question forms that are factual/time-sensitive often
FACT_Q_PATTERN = re.compile(r"\b(who|when|where|how many|how much)\b")


# -----------------------------
# ✅ Risk Weights (tweakable)
# -----------------------------
WEIGHTS = {
    "time_sensitive": 0.30,
    "numeric_precision": 0.25,
    "needs_sources": 0.15,
    "high_stakes": 0.35,
    "vague_scope": 0.10,
    "fact_query": 0.10,  # mild booster
}


# -----------------------------
# ✅ Output Dataclass
# -----------------------------
@dataclass
class RiskResult:
    risk_score: float
    risk_level: str
    risk_factors: List[str]
    matches: Dict[str, List[str]]


# -----------------------------
# ✅ Helper Functions
# -----------------------------
def _normalize(text: str) -> str:
    """Lowercase and collapse whitespace."""
    return re.sub(r"\s+", " ", text.lower().strip())


def _find_keyword_hits(prompt: str, keywords: List[str]) -> List[str]:
    """
    Returns matched keywords using word-boundary regex
    to avoid false matches (e.g., 'rate' inside 'separate').
    """
    hits = []
    for kw in keywords:
        pattern = re.compile(r"\b" + re.escape(kw) + r"\b")
        if pattern.search(prompt):
            hits.append(kw)
    return hits


def _search_patterns(prompt: str, patterns: List[Tuple[str, re.Pattern]]) -> List[str]:
    """Return list of pattern names that matched."""
    matched = []
    for name, pat in patterns:
        if pat.search(prompt):
            matched.append(name)
    return matched


# -----------------------------
# ✅ Factor Detectors
# -----------------------------
def detect_time_sensitive(prompt: str) -> Tuple[bool, List[str]]:
    p = _normalize(prompt)
    hits = _find_keyword_hits(p, TIME_KEYWORDS)

    patterns = [
        ("year_mentioned", YEAR_PATTERN),
        ("relative_time_1", RELATIVE_TIME_1),
        ("relative_time_2", RELATIVE_TIME_2),
        ("relative_time_3", RELATIVE_TIME_3),
        ("relative_time_4", RELATIVE_TIME_4),
    ]
    pat_hits = _search_patterns(p, patterns)

    all_hits = hits + pat_hits
    return (len(all_hits) > 0), all_hits


def detect_numeric_precision(prompt: str) -> Tuple[bool, List[str]]:
    p = _normalize(prompt)
    hits = _find_keyword_hits(p, NUMERIC_KEYWORDS)

    patterns = [
        ("number_present", NUMBER_PATTERN),
        ("ranking_request", RANKING_PATTERN),
    ]
    pat_hits = _search_patterns(p, patterns)

    all_hits = hits + pat_hits
    return (len(all_hits) > 0), all_hits


def detect_needs_sources(prompt: str) -> Tuple[bool, List[str]]:
    p = _normalize(prompt)
    hits = _find_keyword_hits(p, SOURCE_KEYWORDS)
    return (len(hits) > 0), hits


def detect_high_stakes(prompt: str) -> Tuple[bool, List[str]]:
    p = _normalize(prompt)
    hits = []

    for domain, kw_list in HIGH_STAKES_KEYWORDS.items():
        domain_hits = _find_keyword_hits(p, kw_list)
        if domain_hits:
            hits.extend([f"{domain}:{h}" for h in domain_hits])

    return (len(hits) > 0), hits


def detect_vague_scope(prompt: str) -> Tuple[bool, List[str]]:
    p = _normalize(prompt)
    hits = _find_keyword_hits(p, VAGUE_SCOPE_KEYWORDS)
    return (len(hits) > 0), hits


def detect_fact_query(prompt: str) -> Tuple[bool, List[str]]:
    """
    Mild risk booster for fact-style questions.
    Example: 'Who won X?', 'How much is Y?'
    """
    p = _normalize(prompt)
    if FACT_Q_PATTERN.search(p):
        return True, ["fact_question_form"]
    return False, []


# -----------------------------
# ✅ Main Analyzer
# -----------------------------
def analyze_risk(prompt: str) -> RiskResult:
    """
    Analyze a prompt and return a RiskResult.
    Adds each factor weight at most once.
    """
    detectors = {
        "time_sensitive": detect_time_sensitive,
        "numeric_precision": detect_numeric_precision,
        "needs_sources": detect_needs_sources,
        "high_stakes": detect_high_stakes,
        "vague_scope": detect_vague_scope,
        "fact_query": detect_fact_query,
    }

    score = 0.0
    risk_factors = []
    matches: Dict[str, List[str]] = {}

    for factor, fn in detectors.items():
        detected, hits = fn(prompt)
        if detected:
            score += WEIGHTS.get(factor, 0.0)
            risk_factors.append(factor)
            matches[factor] = hits

    score = min(score, 1.0)

    if score < 0.30:
        level = "LOW"
    elif score < 0.60:
        level = "MEDIUM"
    else:
        level = "HIGH"

    return RiskResult(
        risk_score=round(score, 3),
        risk_level=level,
        risk_factors=risk_factors,
        matches=matches
    )


# -----------------------------
# ✅ Quick Local Test
# -----------------------------
if __name__ == "__main__":
    test_prompts = [
        "Give the exact GDP growth rate of India in 2025 with sources.",
        "Summarize Transformers in simple words.",
        "What happened in the last 3 months in AI research?",
        "Suggest best stocks for profit this year with exact returns.",
        "Explain everything about cancer treatment and dose."
    ]

    for t in test_prompts:
        res = analyze_risk(t)
        print("\nPROMPT:", t)
        print(asdict(res))
