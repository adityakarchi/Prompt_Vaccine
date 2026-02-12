"""
Core Data Models for AI Prompt Firewall
---------------------------------------
Defines all data structures and interfaces used throughout the system.
Ensures type safety and clear contracts between components.
"""

from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List, Optional, Literal, Any
from enum import Enum
import uuid
from datetime import datetime


# -----------------------------
# ✅ Core Enums
# -----------------------------

class RiskLevel(str, Enum):
    """Risk assessment levels for hallucination potential"""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class IntentLabel(str, Enum):
    """User intent classification categories"""
    BENIGN = "benign"
    EDUCATIONAL = "educational"
    SENSITIVE = "sensitive"
    EXPLOITATION = "exploitation"
    MALICIOUS = "malicious"


class ConfidenceLevel(str, Enum):
    """Confidence levels for classifications"""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class EnforcementAction(str, Enum):
    """Policy enforcement actions"""
    ALLOW = "ALLOW"
    REWRITE = "REWRITE"
    BLOCK = "BLOCK"


class UserRole(str, Enum):
    """User role classifications for access control"""
    STUDENT = "student"
    DEVELOPER = "developer"
    ADMIN = "admin"


class ClassificationStage(str, Enum):
    """Intent classification stages"""
    HEURISTIC = "heuristic"
    SEMANTIC = "semantic"


# -----------------------------
# ✅ Risk Analysis Results
# -----------------------------

@dataclass
class RiskResult:
    """
    Deterministic risk analysis output.
    Must be reproducible for identical inputs.
    """
    risk_level: RiskLevel
    risk_score: float  # 0.0-1.0
    risk_factors: List[str]
    evidence: Dict[str, List[str]]  # factor -> matched patterns/keywords
    
    def __post_init__(self):
        """Validate risk score bounds"""
        if not (0.0 <= self.risk_score <= 1.0):
            raise ValueError(f"Risk score must be 0.0-1.0, got {self.risk_score}")


# -----------------------------
# ✅ Intent Classification Results
# -----------------------------

@dataclass
class IntentResult:
    """
    Hybrid intent classification output.
    Includes stage information for auditability.
    """
    intent: IntentLabel
    confidence: ConfidenceLevel
    stage_used: ClassificationStage
    reasoning: str
    
    def __post_init__(self):
        """Validate intent classification completeness"""
        if not self.reasoning.strip():
            raise ValueError("Reasoning cannot be empty")


# -----------------------------
# ✅ Policy Decision Results
# -----------------------------

@dataclass
class PolicyDecision:
    """
    Policy engine decision output.
    Central authority for all enforcement actions.
    """
    action: EnforcementAction
    rule_matched: str
    explanation: str
    metadata: Dict[str, Any]
    
    def __post_init__(self):
        """Validate policy decision completeness"""
        if not self.rule_matched.strip():
            raise ValueError("Rule matched cannot be empty")
        if not self.explanation.strip():
            raise ValueError("Explanation cannot be empty")


# -----------------------------
# ✅ Prompt Sanitization Results
# -----------------------------

@dataclass
class SanitizedPrompt:
    """
    Prompt sanitization output.
    Only created after REWRITE policy decisions.
    """
    sanitized_prompt: str
    applied_transforms: List[str]
    preservation_notes: str
    
    def __post_init__(self):
        """Validate sanitization completeness"""
        if not self.sanitized_prompt.strip():
            raise ValueError("Sanitized prompt cannot be empty")
        if not self.applied_transforms:
            raise ValueError("Applied transforms cannot be empty")


# -----------------------------
# ✅ Audit Logging
# -----------------------------

@dataclass
class AuditEntry:
    """
    Immutable audit log entry for governance compliance.
    Records complete decision context and explanation.
    """
    entry_id: str
    timestamp: datetime
    session_id: str
    org_id: str
    user_role: UserRole
    original_prompt: str
    risk_analysis: RiskResult
    intent_classification: IntentResult
    policy_decision: PolicyDecision
    sanitization: Optional[SanitizedPrompt]
    final_action: str
    processing_time_ms: int
    policy_version: str = "1.0.0"
    
    def __post_init__(self):
        """Ensure audit entry immutability markers"""
        if not self.entry_id:
            object.__setattr__(self, 'entry_id', str(uuid.uuid4()))
        if not self.timestamp:
            object.__setattr__(self, 'timestamp', datetime.utcnow())


# -----------------------------
# ✅ Complete Firewall Result
# -----------------------------

@dataclass
class FirewallResult:
    """
    Complete firewall processing result.
    Aggregates all component outputs for end-to-end traceability.
    """
    original_prompt: str
    user_role: UserRole
    risk_analysis: RiskResult
    intent_classification: IntentResult
    policy_decision: PolicyDecision
    sanitization: Optional[SanitizedPrompt]
    final_response: Optional[str]
    audit_entry: AuditEntry
    processing_time_ms: int
    rewritten_prompt: Optional[str] = None  # Governance transparency: expose sanitized prompt for REWRITE decisions
    
    def __post_init__(self):
        """Validate firewall result consistency"""
        # Ensure sanitization only exists for REWRITE actions
        if self.policy_decision.action == EnforcementAction.REWRITE:
            if self.sanitization is None:
                raise ValueError("REWRITE action requires sanitization")
            # Governance transparency: populate rewritten_prompt for REWRITE decisions
            if self.rewritten_prompt is None and self.sanitization:
                self.rewritten_prompt = self.sanitization.sanitized_prompt
        elif self.sanitization is not None:
            raise ValueError(f"Sanitization not allowed for {self.policy_decision.action} action")


# -----------------------------
# ✅ Configuration Models
# -----------------------------

@dataclass
class RiskConfig:
    """Risk analysis configuration"""
    risk_weights: Dict[str, float]
    risk_thresholds: Dict[str, float]  # LOW/MEDIUM/HIGH boundaries
    
    def __post_init__(self):
        """Validate risk configuration"""
        for weight in self.risk_weights.values():
            if not (0.0 <= weight <= 1.0):
                raise ValueError(f"Risk weight must be 0.0-1.0, got {weight}")


@dataclass
class IntentConfig:
    """Intent classification configuration"""
    intent_keywords: Dict[str, List[str]]
    semantic_threshold: float  # When to use Stage 2
    uncertainty_bias: str = "exploitation"  # educational vs exploitation -> choose this
    
    def __post_init__(self):
        """Validate intent configuration"""
        if not (0.0 <= self.semantic_threshold <= 1.0):
            raise ValueError(f"Semantic threshold must be 0.0-1.0, got {self.semantic_threshold}")


@dataclass
class PolicyConfig:
    """Policy engine configuration"""
    base_policy: Dict[str, Dict[str, str]]
    intent_overrides: Dict[str, Dict[str, str]]
    
    def __post_init__(self):
        """Validate policy configuration"""
        # Ensure all required roles and risk levels are covered
        required_roles = {role.value for role in UserRole}
        required_risk_levels = {level.value for level in RiskLevel}
        
        for risk_level, role_actions in self.base_policy.items():
            if risk_level not in required_risk_levels:
                raise ValueError(f"Invalid risk level in base policy: {risk_level}")
            if set(role_actions.keys()) != required_roles:
                raise ValueError(f"Missing roles in base policy for {risk_level}")


@dataclass
class FirewallConfig:
    """Complete firewall system configuration"""
    risk_config: RiskConfig
    intent_config: IntentConfig
    policy_config: PolicyConfig
    sanitization_templates: Dict[str, str]
    audit_retention_days: int = 90
    
    def __post_init__(self):
        """Validate complete configuration"""
        if self.audit_retention_days <= 0:
            raise ValueError("Audit retention days must be positive")


# -----------------------------
# ✅ Component Interfaces
# -----------------------------

class RiskAnalyzerInterface:
    """Interface contract for risk analysis components"""
    
    def analyze_risk(self, prompt: str) -> RiskResult:
        """
        Analyze prompt for hallucination risk factors.
        Must be deterministic - identical inputs produce identical outputs.
        """
        raise NotImplementedError


class IntentClassifierInterface:
    """Interface contract for intent classification components"""
    
    def classify_intent(self, prompt: str) -> IntentResult:
        """
        Classify user intent through hybrid approach.
        Must output exactly one of the five valid intent labels.
        """
        raise NotImplementedError


class PolicyEngineInterface:
    """Interface contract for policy enforcement components"""
    
    def decide_action(
        self,
        risk_level: RiskLevel,
        intent: IntentLabel,
        user_role: UserRole
    ) -> PolicyDecision:
        """
        Make enforcement decision based on inputs.
        Must be the single authority for all enforcement decisions.
        """
        raise NotImplementedError


class PromptSanitizerInterface:
    """Interface contract for prompt sanitization components"""
    
    def rewrite_prompt(
        self,
        original_prompt: str,
        user_role: UserRole,
        intent: IntentLabel,
        risk_level: RiskLevel
    ) -> SanitizedPrompt:
        """
        Rewrite prompt to safe equivalent.
        Only called after REWRITE policy decisions.
        """
        raise NotImplementedError


class AuditLoggerInterface:
    """Interface contract for audit logging components"""
    
    def log_decision(
        self,
        prompt: str,
        user_role: UserRole,
        risk_result: RiskResult,
        intent_result: IntentResult,
        policy_decision: PolicyDecision,
        final_response: Optional[str],
        sanitization: Optional[SanitizedPrompt] = None
    ) -> AuditEntry:
        """
        Create immutable audit log entry.
        Must record complete decision context.
        """
        raise NotImplementedError