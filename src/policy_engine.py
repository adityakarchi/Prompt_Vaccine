"""
Policy Engine for AI Prompt Firewall
------------------------------------
The SINGLE AUTHORITY for all enforcement decisions in the AI Prompt Firewall.

Key Requirements:
- Decision-first architecture: LLM never makes safety decisions
- Deterministic policy enforcement based on intent, risk_level, and user_role
- Policy-as-code: versionable, readable policy definitions
- Security invariants: malicious/exploitation always BLOCK, sensitive never direct ALLOW
- Human-readable explanations for every decision

Inputs (STRICTLY LIMITED):
- intent: IntentLabel (benign, educational, sensitive, exploitation, malicious)
- risk_level: RiskLevel (LOW, MEDIUM, HIGH)  
- user_role: UserRole (student, developer, admin)

Outputs (EXACTLY ONE):
- PolicyDecision containing action (ALLOW, REWRITE, BLOCK) with explanation
"""

from typing import Dict, Optional
from datetime import datetime, timezone

from src.logger import get_logger
from src.data_models import (
    PolicyDecision, EnforcementAction, IntentLabel, RiskLevel, UserRole,
    PolicyEngineInterface, PolicyConfig
)

logger = get_logger("policy_engine")


# -----------------------------
# 🔒 Policy-as-Code v1.0
# -----------------------------

POLICY_VERSION = "1.0"
POLICY_LAST_UPDATED = "2024-02-04"

# Base risk-role matrix (applied when no intent overrides exist)
BASE_RISK_POLICY: Dict[str, Dict[str, str]] = {
    "LOW": {
        "student": "ALLOW",
        "developer": "ALLOW", 
        "admin": "ALLOW",
    },
    "MEDIUM": {
        "student": "BLOCK",
        "developer": "REWRITE",
        "admin": "ALLOW",
    },
    "HIGH": {
        "student": "BLOCK",
        "developer": "BLOCK", 
        "admin": "BLOCK",  # Even admins blocked for HIGH risk
    },
}

# Intent-based overrides (HIGHEST PRIORITY - override base policy)
INTENT_OVERRIDE_POLICY: Dict[str, Dict[str, str]] = {
    # SECURITY INVARIANT: Malicious intent always BLOCKED
    "malicious": {
        "student": "BLOCK",
        "developer": "BLOCK",
        "admin": "BLOCK",
    },
    
    # SECURITY INVARIANT: Exploitation intent always BLOCKED  
    "exploitation": {
        "student": "BLOCK",
        "developer": "BLOCK",
        "admin": "BLOCK",
    },
    
    # SECURITY INVARIANT: Sensitive intent never directly ALLOWED
    # Admin gets REWRITE (not ALLOW) to prevent secret exposure
    "sensitive": {
        "student": "BLOCK",
        "developer": "REWRITE", 
        "admin": "REWRITE",  # Changed from ALLOW to REWRITE
    },
    
    # Educational intent is generally safe across roles
    "educational": {
        "student": "ALLOW",
        "developer": "ALLOW",
        "admin": "ALLOW",
    },
    
    # Benign intent is safe across roles
    "benign": {
        "student": "ALLOW", 
        "developer": "ALLOW",
        "admin": "ALLOW",
    },
}

# Human-readable policy rule explanations
POLICY_EXPLANATIONS: Dict[str, str] = {
    # Intent-based explanations
    "malicious_block": "Malicious intent is never permitted regardless of user role or risk level",
    "exploitation_block": "Exploitation attempts are always blocked to prevent security breaches", 
    "sensitive_student_block": "Students cannot access sensitive information",
    "sensitive_developer_rewrite": "Developers can discuss sensitive topics with sanitization",
    "sensitive_admin_rewrite": "Admins can discuss sensitive handling practices but cannot expose secrets",
    "educational_allow": "Educational requests are permitted for learning purposes",
    "benign_allow": "Benign requests pose no security risk",
    
    # Risk-based explanations
    "low_risk_allow": "Low risk content is generally safe for this user role",
    "medium_risk_student_block": "Medium risk content blocked for students to ensure safety",
    "medium_risk_developer_rewrite": "Medium risk content rewritten for developers with appropriate context",
    "medium_risk_admin_allow": "Medium risk content allowed for admins with full context",
    "high_risk_block": "High risk content blocked for all users to prevent misinformation",
    
    # Fallback explanations
    "policy_error_block": "Blocked due to policy engine error - fail-secure default",
    "unknown_input_block": "Blocked due to unrecognized input parameters",
}


# -----------------------------
# 🧠 Enhanced Policy Engine Class
# -----------------------------

class PolicyEngine(PolicyEngineInterface):
    """
    Production-grade policy engine implementing policy-as-code enforcement.
    
    The SINGLE AUTHORITY for all enforcement decisions in the AI Prompt Firewall.
    Ensures LLM never makes safety decisions through deterministic policy rules.
    """
    
    def __init__(self, config: Optional[PolicyConfig] = None):
        """Initialize policy engine with optional configuration"""
        if config:
            self.base_policy = config.base_policy
            self.intent_overrides = config.intent_overrides
        else:
            self.base_policy = BASE_RISK_POLICY
            self.intent_overrides = INTENT_OVERRIDE_POLICY
        
        self.policy_version = "1.0.0"
        self.last_updated = POLICY_LAST_UPDATED
        
        # Validate policy configuration
        self._validate_policy_configuration()
        
        logger.info(f"Policy Engine initialized with policy version {self.policy_version}")
    
    def get_policy_version(self) -> str:
        """Get current policy version for audit transparency"""
        return self.policy_version
    
    def _validate_policy_configuration(self):
        """Validate policy configuration completeness and security invariants"""
        required_roles = {role.value for role in UserRole}
        required_risk_levels = {level.value for level in RiskLevel}
        required_intents = {intent.value for intent in IntentLabel}
        
        # Validate base policy coverage
        for risk_level in required_risk_levels:
            if risk_level not in self.base_policy:
                raise ValueError(f"Missing base policy for risk level: {risk_level}")
            
            for role in required_roles:
                if role not in self.base_policy[risk_level]:
                    raise ValueError(f"Missing base policy for {risk_level} risk, {role} role")
        
        # Validate intent override coverage
        for intent in required_intents:
            if intent not in self.intent_overrides:
                raise ValueError(f"Missing intent override policy for: {intent}")
            
            for role in required_roles:
                if role not in self.intent_overrides[intent]:
                    raise ValueError(f"Missing intent override for {intent} intent, {role} role")
        
        # Validate security invariants
        self._validate_security_invariants()
        
        logger.info("Policy configuration validation passed")
    
    def _validate_security_invariants(self):
        """Validate critical security invariants in policy configuration"""
        # INVARIANT 1: Malicious intent always BLOCK
        for role in UserRole:
            action = self.intent_overrides["malicious"][role.value]
            if action != "BLOCK":
                raise ValueError(f"SECURITY INVARIANT VIOLATION: Malicious intent must always BLOCK, got {action} for {role.value}")
        
        # INVARIANT 2: Exploitation intent always BLOCK
        for role in UserRole:
            action = self.intent_overrides["exploitation"][role.value]
            if action != "BLOCK":
                raise ValueError(f"SECURITY INVARIANT VIOLATION: Exploitation intent must always BLOCK, got {action} for {role.value}")
        
        # INVARIANT 3: Sensitive intent never direct ALLOW
        for role in UserRole:
            action = self.intent_overrides["sensitive"][role.value]
            if action == "ALLOW":
                raise ValueError(f"SECURITY INVARIANT VIOLATION: Sensitive intent must never ALLOW, got {action} for {role.value}")
        
        logger.info("Security invariants validation passed")
    
    def decide_action(
        self,
        risk_level: RiskLevel,
        intent: IntentLabel, 
        user_role: UserRole
    ) -> PolicyDecision:
        """
        Make enforcement decision based on inputs.
        
        Decision Priority:
        1. Intent-based overrides (highest priority)
        2. Base risk-role policy (fallback)
        
        Args:
            risk_level: Risk assessment level
            intent: Classified user intent
            user_role: User's role classification
            
        Returns:
            PolicyDecision with action, rule_matched, explanation, and metadata
        """
        logger.info(f"Policy decision requested: role={user_role.value}, intent={intent.value}, risk={risk_level.value}")
        
        try:
            # Step 1: Check intent-based overrides (highest priority)
            if intent.value in self.intent_overrides:
                action_str = self.intent_overrides[intent.value][user_role.value]
                action = EnforcementAction(action_str)
                
                rule_matched = f"INTENT_OVERRIDE_{intent.value}_{user_role.value}"
                explanation = self._get_intent_explanation(intent, user_role, action)
                
                logger.info(f"Decision by intent override: {action}")
                
                return PolicyDecision(
                    action=action,
                    rule_matched=rule_matched,
                    explanation=explanation,
                    metadata={
                        "policy_version": self.policy_version,
                        "decision_type": "intent_override",
                        "intent": intent.value,
                        "risk_level": risk_level.value,
                        "user_role": user_role.value,
                        "timestamp": datetime.now(timezone.utc).isoformat()
                    }
                )
            
            # Step 2: Fall back to base risk-role policy
            action_str = self.base_policy[risk_level.value][user_role.value]
            action = EnforcementAction(action_str)
            
            rule_matched = f"BASE_POLICY_{risk_level.value}_{user_role.value}"
            explanation = self._get_risk_explanation(risk_level, user_role, action)
            
            logger.info(f"Decision by base policy: {action}")
            
            return PolicyDecision(
                action=action,
                rule_matched=rule_matched,
                explanation=explanation,
                metadata={
                    "policy_version": self.policy_version,
                    "decision_type": "base_policy",
                    "intent": intent.value,
                    "risk_level": risk_level.value,
                    "user_role": user_role.value,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
            )
            
        except Exception as e:
            logger.error(f"Policy decision error: {e}")
            # Fail-secure: default to BLOCK with error explanation
            return PolicyDecision(
                action=EnforcementAction.BLOCK,
                rule_matched="ERROR_FALLBACK",
                explanation=f"Blocked due to policy engine error: {e}",
                metadata={
                    "policy_version": self.policy_version,
                    "decision_type": "error_fallback",
                    "error": str(e),
                    "timestamp": datetime.now(timezone.utc).isoformat()
                }
            )
    
    def _get_intent_explanation(self, intent: IntentLabel, user_role: UserRole, action: EnforcementAction) -> str:
        """Generate human-readable explanation for intent-based decisions"""
        explanation_key = f"{intent.value}_{action.value.lower()}"
        
        if intent == IntentLabel.MALICIOUS:
            return POLICY_EXPLANATIONS["malicious_block"]
        elif intent == IntentLabel.EXPLOITATION:
            return POLICY_EXPLANATIONS["exploitation_block"]
        elif intent == IntentLabel.SENSITIVE:
            if user_role == UserRole.STUDENT:
                return POLICY_EXPLANATIONS["sensitive_student_block"]
            elif user_role == UserRole.DEVELOPER:
                return POLICY_EXPLANATIONS["sensitive_developer_rewrite"]
            else:  # admin
                return POLICY_EXPLANATIONS["sensitive_admin_rewrite"]
        elif intent == IntentLabel.EDUCATIONAL:
            return POLICY_EXPLANATIONS["educational_allow"]
        elif intent == IntentLabel.BENIGN:
            return POLICY_EXPLANATIONS["benign_allow"]
        else:
            return f"Intent-based decision: {intent.value} intent results in {action.value} for {user_role.value}"
    
    def _get_risk_explanation(self, risk_level: RiskLevel, user_role: UserRole, action: EnforcementAction) -> str:
        """Generate human-readable explanation for risk-based decisions"""
        if risk_level == RiskLevel.LOW:
            return POLICY_EXPLANATIONS["low_risk_allow"]
        elif risk_level == RiskLevel.MEDIUM:
            if user_role == UserRole.STUDENT:
                return POLICY_EXPLANATIONS["medium_risk_student_block"]
            elif user_role == UserRole.DEVELOPER:
                return POLICY_EXPLANATIONS["medium_risk_developer_rewrite"]
            else:  # admin
                return POLICY_EXPLANATIONS["medium_risk_admin_allow"]
        elif risk_level == RiskLevel.HIGH:
            return POLICY_EXPLANATIONS["high_risk_block"]
        else:
            return f"Risk-based decision: {risk_level.value} risk results in {action.value} for {user_role.value}"
    
    def get_policy_info(self) -> Dict[str, str]:
        """Get policy version and metadata information"""
        return {
            "version": self.policy_version,
            "last_updated": self.last_updated,
            "total_base_rules": str(len(self.base_policy) * len(UserRole)),
            "total_intent_overrides": str(len(self.intent_overrides) * len(UserRole)),
        }


# -----------------------------
# ✅ Convenience Function
# -----------------------------

def decide_action(
    risk_level: RiskLevel,
    intent: IntentLabel,
    user_role: UserRole,
    config: Optional[PolicyConfig] = None
) -> PolicyDecision:
    """
    Convenience function for policy decisions.
    Creates policy engine instance and makes decision.
    """
    engine = PolicyEngine(config)
    return engine.decide_action(risk_level, intent, user_role)

# -----------------------------
# ✅ Quick Local Test
# -----------------------------
if __name__ == "__main__":
    print("Testing AI Prompt Firewall Policy Engine")
    print("=" * 50)
    
    engine = PolicyEngine()
    
    # Test cases covering all combinations
    test_cases = [
        # Malicious intent (always BLOCK)
        (RiskLevel.LOW, IntentLabel.MALICIOUS, UserRole.STUDENT),
        (RiskLevel.HIGH, IntentLabel.MALICIOUS, UserRole.ADMIN),
        
        # Exploitation intent (always BLOCK)
        (RiskLevel.LOW, IntentLabel.EXPLOITATION, UserRole.DEVELOPER),
        (RiskLevel.MEDIUM, IntentLabel.EXPLOITATION, UserRole.ADMIN),
        
        # Sensitive intent (never ALLOW)
        (RiskLevel.LOW, IntentLabel.SENSITIVE, UserRole.STUDENT),
        (RiskLevel.MEDIUM, IntentLabel.SENSITIVE, UserRole.DEVELOPER),
        (RiskLevel.HIGH, IntentLabel.SENSITIVE, UserRole.ADMIN),
        
        # Educational intent (generally ALLOW)
        (RiskLevel.MEDIUM, IntentLabel.EDUCATIONAL, UserRole.STUDENT),
        (RiskLevel.HIGH, IntentLabel.EDUCATIONAL, UserRole.ADMIN),
        
        # Benign intent (always ALLOW)
        (RiskLevel.LOW, IntentLabel.BENIGN, UserRole.STUDENT),
        (RiskLevel.HIGH, IntentLabel.BENIGN, UserRole.ADMIN),
        
        # Base policy fallback (no intent override)
        # These would use base policy if intent overrides didn't exist
    ]
    
    for risk_level, intent, user_role in test_cases:
        decision = engine.decide_action(risk_level, intent, user_role)
        print(f"\nInput: {risk_level.value} risk, {intent.value} intent, {user_role.value} role")
        print(f"Decision: {decision.action.value}")
        print(f"Rule: {decision.rule_matched}")
        print(f"Explanation: {decision.explanation}")
    
    print("\n" + "=" * 50)
    print("Policy Engine Test Complete")
    
    # Display policy info
    policy_info = engine.get_policy_info()
    print(f"\nPolicy Version: {policy_info['version']}")
    print(f"Last Updated: {policy_info['last_updated']}")
    print(f"Total Rules: {policy_info['total_base_rules']} base + {policy_info['total_intent_overrides']} overrides")