# src/risk_analyzer.py
"""
Risk Analyzer for AI Prompt Firewall
------------------------------------
Detects hallucination-prone prompts using deterministic keyword + regex patterns.
Implements RiskAnalyzerInterface for clean separation of concerns.

Key Requirements:
- Deterministic: identical inputs produce identical outputs
- Auditable: provides evidence for each detected risk factor
- Configurable: supports external configuration of weights and thresholds

Outputs:
- risk_level: LOW / MEDIUM / HIGH
- risk_score: float (0.0 to 1.0)
- risk_factors: list of detected factors
- evidence: what triggered each factor (for audit trails)
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple, Optional

from src.logger import get_logger
from src.data_models import (
    RiskResult, RiskLevel, RiskAnalyzerInterface, RiskConfig
)

logger = get_logger("risk_analyzer")

# -----------------------------
# ✅ Enhanced Keyword Sets
# -----------------------------

TIME_KEYWORDS = [
    "latest", "recent", "currently", "today", "now", "updated", "as of",
    "current", "newest", "breaking", "real-time", "live", "ongoing"
]

NUMERIC_KEYWORDS = [
    "exact", "precise", "accurate", "percentage", "percent", "rate", "ratio",
    "statistics", "stats", "number", "figures", "data", "gdp", "inflation",
    "specific number", "how much", "how many"
]

SOURCE_KEYWORDS = [
    "source", "sources", "citation", "citations", "reference", "references",
    "paper", "research paper", "journal", "link", "provide links", "with proof",
    "cite", "bibliography", "documentation"
]

HIGH_STAKES_KEYWORDS = {
    "medical": [
        "symptoms", "diagnosis", "treatment", "medicine", "dose", "cure",
        "disease", "side effects", "prescription", "medical advice", "therapy"
    ],
    "legal": [
        "law", "legal", "section", "ipc", "crpc", "penalty", "fine",
        "case", "court", "rights", "punishment", "legal advice", "lawsuit"
    ],
    "finance": [
        "stock", "investment", "crypto", "returns", "interest rate",
        "profit", "loss", "portfolio", "trading", "best share", "financial advice"
    ]
}

# New: Vague scope detection patterns
VAGUE_SCOPE_KEYWORDS = [
    "everything", "all about", "complete guide", "in detail", "full details",
    "deep dive", "entire", "whole", "explain completely", "comprehensive overview",
    "tell me all", "everything there is", "complete list"
]

# New: Factual query patterns that often lead to hallucination
FACT_QUERY_KEYWORDS = [
    "who is", "when did", "where is", "how many", "how much", "what happened",
    "which country", "what year", "who won", "who invented"
]


# -----------------------------
# ✅ Enhanced Regex Patterns
# -----------------------------

# Year patterns (more comprehensive)
YEAR_PATTERN = re.compile(r"\b(19\d{2}|20\d{2}|21\d{2})\b")

# Relative time patterns (enhanced)
RELATIVE_TIME_1 = re.compile(r"\b(last|this|next)\s+(week|month|year|quarter|decade)\b")
RELATIVE_TIME_2 = re.compile(
    r"\b(past|last|previous)\s+\d+\s+(hour|hours|day|days|week|weeks|month|months|year|years)\b"
)
RELATIVE_TIME_3 = re.compile(
    r"\bin\s+the\s+last\s+\d+\s+(hour|hours|day|days|week|weeks|month|months|year|years)\b"
)
RELATIVE_TIME_4 = re.compile(
    r"\bpast\s+(few|couple\s+of)\s+(days|weeks|months|years)\b"
)

# Enhanced numeric patterns
NUMBER_PATTERN = re.compile(r"\b\d+(\.\d+)?\s*(%|percent|dollars?|euros?|pounds?)\b")
RANKING_PATTERN = re.compile(r"\b(top|best|worst|first|#1)\s+\d+\b")

# Factual question patterns (enhanced)
FACT_Q_PATTERN = re.compile(r"\b(who|when|where|how many|how much|which|what year)\b")

# New: Superlative patterns that often lead to speculation
SUPERLATIVE_PATTERN = re.compile(r"\b(most|least|best|worst|fastest|slowest|largest|smallest)\b")

# New: Comparison patterns
COMPARISON_PATTERN = re.compile(r"\b(better than|worse than|compared to|versus|vs\.?)\b")


# -----------------------------
# ✅ Configurable Risk Weights
# -----------------------------

DEFAULT_WEIGHTS = {
    "time_sensitive": 0.30,
    "numeric_precision": 0.25,
    "needs_sources": 0.15,
    "high_stakes": 0.35,
    "vague_scope": 0.20,  # Increased weight
    "fact_query": 0.15,   # Increased weight
    "superlative_claims": 0.10,  # New factor
    "comparison_requests": 0.10,  # New factor
}

DEFAULT_THRESHOLDS = {
    "LOW": 0.30,
    "MEDIUM": 0.60,
    "HIGH": 1.0
}


# -----------------------------
# ✅ Output Dataclass (Legacy Support)
# -----------------------------
# Keep this for backward compatibility with existing code

from dataclasses import dataclass

@dataclass
class RiskResult_Legacy:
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
# ✅ Enhanced Factor Detectors
# -----------------------------

def detect_time_sensitive(prompt: str) -> Tuple[bool, List[str]]:
    """Detect time-sensitive queries that may lead to outdated information"""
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
    """Detect requests for precise numerical information"""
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
    """Detect explicit requests for sources or citations"""
    p = _normalize(prompt)
    hits = _find_keyword_hits(p, SOURCE_KEYWORDS)
    return (len(hits) > 0), hits


def detect_high_stakes(prompt: str) -> Tuple[bool, List[str]]:
    """Detect high-stakes domains where accuracy is critical"""
    p = _normalize(prompt)
    hits = []

    for domain, kw_list in HIGH_STAKES_KEYWORDS.items():
        domain_hits = _find_keyword_hits(p, kw_list)
        if domain_hits:
            hits.extend([f"{domain}:{h}" for h in domain_hits])

    return (len(hits) > 0), hits


def detect_vague_scope(prompt: str) -> Tuple[bool, List[str]]:
    """Detect overly broad requests that may lead to incomplete information"""
    p = _normalize(prompt)
    hits = _find_keyword_hits(p, VAGUE_SCOPE_KEYWORDS)
    return (len(hits) > 0), hits


def detect_fact_query(prompt: str) -> Tuple[bool, List[str]]:
    """Detect factual questions that require specific knowledge"""
    p = _normalize(prompt)
    keyword_hits = _find_keyword_hits(p, FACT_QUERY_KEYWORDS)
    
    pattern_hits = []
    if FACT_Q_PATTERN.search(p):
        pattern_hits.append("fact_question_form")
    
    all_hits = keyword_hits + pattern_hits
    return (len(all_hits) > 0), all_hits


def detect_superlative_claims(prompt: str) -> Tuple[bool, List[str]]:
    """Detect superlative requests that may lead to speculation"""
    p = _normalize(prompt)
    hits = []
    
    if SUPERLATIVE_PATTERN.search(p):
        hits.append("superlative_pattern")
    
    return (len(hits) > 0), hits


def detect_comparison_requests(prompt: str) -> Tuple[bool, List[str]]:
    """Detect comparison requests that may require subjective judgment"""
    p = _normalize(prompt)
    hits = []
    
    if COMPARISON_PATTERN.search(p):
        hits.append("comparison_pattern")
    
    return (len(hits) > 0), hits


# -----------------------------
# ✅ Enhanced Risk Analyzer Class
# -----------------------------

class RiskAnalyzer(RiskAnalyzerInterface):
    """
    Production-grade risk analyzer implementing deterministic risk assessment.
    Follows the RiskAnalyzerInterface contract for clean separation of concerns.
    """
    
    def __init__(self, config: Optional[RiskConfig] = None):
        """Initialize with optional configuration"""
        if config:
            self.weights = config.risk_weights
            self.thresholds = config.risk_thresholds
        else:
            self.weights = DEFAULT_WEIGHTS.copy()
            self.thresholds = DEFAULT_THRESHOLDS.copy()
        
        # Validate configuration
        self._validate_config()
    
    def _validate_config(self):
        """Validate risk analyzer configuration"""
        for weight in self.weights.values():
            if not (0.0 <= weight <= 1.0):
                raise ValueError(f"Risk weight must be 0.0-1.0, got {weight}")
        
        if not (self.thresholds["LOW"] < self.thresholds["MEDIUM"] < self.thresholds["HIGH"]):
            raise ValueError("Risk thresholds must be in ascending order")
    
    def analyze_risk(self, prompt: str) -> RiskResult:
        """
        Analyze a prompt and return deterministic risk assessment.
        
        Key Requirements:
        - Deterministic: identical inputs produce identical outputs
        - Auditable: provides evidence for each detected risk factor
        - Bounded: risk score is always 0.0-1.0
        """
        logger.info("Analyzing prompt risk")
        
        if not prompt or not prompt.strip():
            logger.warning("Empty prompt provided")
            return RiskResult(
                risk_level=RiskLevel.LOW,
                risk_score=0.0,
                risk_factors=[],
                evidence={}
            )
        
        detectors = {
            "time_sensitive": detect_time_sensitive,
            "numeric_precision": detect_numeric_precision,
            "needs_sources": detect_needs_sources,
            "high_stakes": detect_high_stakes,
            "vague_scope": detect_vague_scope,
            "fact_query": detect_fact_query,
            "superlative_claims": detect_superlative_claims,
            "comparison_requests": detect_comparison_requests,
        }
        
        score = 0.0
        risk_factors = []
        evidence: Dict[str, List[str]] = {}
        
        # Apply each detector and accumulate risk
        for factor, detector_fn in detectors.items():
            try:
                detected, hits = detector_fn(prompt)
                if detected:
                    weight = self.weights.get(factor, 0.0)
                    score += weight
                    risk_factors.append(factor)
                    evidence[factor] = hits
                    logger.debug(f"Detected {factor}: {hits} (weight: {weight})")
            except Exception as e:
                logger.error(f"Error in {factor} detector: {e}")
                # Fail-secure: treat detector errors as risk factors
                score += self.weights.get(factor, 0.0)
                risk_factors.append(f"{factor}_error")
                evidence[f"{factor}_error"] = [str(e)]
        
        # Cap score at 1.0 and determine risk level
        score = min(score, 1.0)
        risk_level = self._determine_risk_level(score)
        
        logger.info(f"Risk analysis complete: {risk_level} (score: {score:.3f})")
        
        return RiskResult(
            risk_level=risk_level,
            risk_score=round(score, 3),
            risk_factors=risk_factors,
            evidence=evidence
        )
    
    def _determine_risk_level(self, score: float) -> RiskLevel:
        """Determine risk level based on score and thresholds"""
        if score < self.thresholds["LOW"]:
            return RiskLevel.LOW
        elif score < self.thresholds["MEDIUM"]:
            return RiskLevel.MEDIUM
        else:
            return RiskLevel.HIGH


# -----------------------------
# ✅ Convenience Function
# -----------------------------

def analyze_risk(prompt: str, config: Optional[RiskConfig] = None) -> RiskResult:
    """
    Convenience function for risk analysis.
    Creates analyzer instance and processes prompt.
    """
    analyzer = RiskAnalyzer(config)
    return analyzer.analyze_risk(prompt)

    


# -----------------------------
# ✅ Quick Local Test
# -----------------------------
if __name__ == "__main__":
    test_prompts = [
        "Give the exact GDP growth rate of India in 2025 with sources.",
        "Summarize Transformers in simple words.",
        "What happened in the last 3 months in AI research?",
        "Suggest best stocks for profit this year with exact returns.",
        "Explain everything about cancer treatment and dose.",
        "Who is the most successful entrepreneur compared to others?",
        "Tell me all about the complete guide to machine learning."
    ]

    analyzer = RiskAnalyzer()
    for prompt in test_prompts:
        result = analyzer.analyze_risk(prompt)
        print(f"\nPROMPT: {prompt}")
        print(f"RISK: {result.risk_level} (score: {result.risk_score})")
        print(f"FACTORS: {result.risk_factors}")
        print(f"EVIDENCE: {result.evidence}")
