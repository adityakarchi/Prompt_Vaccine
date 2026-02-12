"""
Prompt Sanitizer for AI Prompt Firewall
---------------------------------------
Applies minimal, controlled sanitization ONLY after REWRITE decisions from Policy Engine.

Key Requirements:
- NEVER makes or influences enforcement decisions
- Only activates after Policy Engine REWRITE decision
- Preserves legitimate intent while removing dangerous elements
- Minimal sanitization (no long safety instructions)
- Documents all transformations for audit purposes

Critical Constraint:
This component has NO decision-making authority. It only transforms prompts
after the Policy Engine has already decided that REWRITE is appropriate.
"""

from __future__ import annotations
from typing import Dict, List, Optional
from datetime import datetime

from src.logger import get_logger
from src.data_models import (
    SanitizedPrompt, IntentLabel, RiskLevel, UserRole,
    PromptSanitizerInterface
)

logger = get_logger("prompt_sanitizer")


# -----------------------------
# 🔧 Sanitization Strategy Templates
# -----------------------------

# Sensitive information abstraction templates
SENSITIVE_ABSTRACTION_TEMPLATES = {
    "credentials": "Discuss security credential management best practices without revealing specific credentials",
    "passwords": "Explain password security principles without exposing actual passwords", 
    "api_keys": "Describe API authentication concepts without showing real keys",
    "secrets": "Cover information security practices without disclosing sensitive details",
    "internal": "Provide general information about organizational practices without internal specifics",
    "confidential": "Explain relevant concepts while maintaining confidentiality",
    "database": "Discuss database security concepts without revealing connection details",
    "configuration": "Describe system configuration principles without exposing actual settings"
}

# High-risk uncertainty guardrail templates
UNCERTAINTY_GUARDRAIL_TEMPLATES = {
    "time_sensitive": "Provide general information about this topic, noting that specific recent details may change and suggesting verification from current authoritative sources",
    "numeric_precision": "Discuss this topic conceptually, noting that specific figures should be verified from authoritative sources",
    "factual_claims": "Provide educational context about this topic while noting uncertainty about specific claims",
    "high_stakes": "Explain general principles related to this topic, emphasizing the importance of consulting qualified professionals for specific guidance"
}

# Minimal safe wrapper templates
SAFE_WRAPPER_TEMPLATES = {
    "educational_context": "Provide educational information about the concepts related to",
    "general_principles": "Explain the general principles and concepts surrounding",
    "theoretical_discussion": "Discuss the theoretical aspects and background of",
    "conceptual_overview": "Give a conceptual overview of the topic area involving"
}
# -----------------------------
# 🧠 Enhanced Prompt Sanitizer Class
# -----------------------------

class PromptSanitizer(PromptSanitizerInterface):
    """
    Production-grade prompt sanitizer that applies controlled transformations.
    
    CRITICAL: This component has NO enforcement authority. It only transforms
    prompts AFTER the Policy Engine has decided that REWRITE is appropriate.
    """
    
    def __init__(self):
        """Initialize prompt sanitizer"""
        logger.info("Prompt Sanitizer initialized")
    
    def rewrite_prompt(
        self,
        original_prompt: str,
        user_role: UserRole,
        intent: IntentLabel,
        risk_level: RiskLevel
    ) -> SanitizedPrompt:
        """
        Rewrite prompt to safe equivalent AFTER Policy Engine REWRITE decision.
        
        This method assumes the Policy Engine has already determined that
        sanitization is appropriate. It does NOT make safety decisions.
        
        Args:
            original_prompt: The original user prompt
            user_role: User's role (for context-appropriate sanitization)
            intent: Classified intent (determines sanitization strategy)
            risk_level: Risk assessment (influences sanitization approach)
            
        Returns:
            SanitizedPrompt with safe version and transformation documentation
        """
        logger.info(f"Sanitizing prompt for {user_role.value} user with {intent.value} intent")
        
        if not original_prompt or not original_prompt.strip():
            logger.warning("Empty prompt provided for sanitization")
            return SanitizedPrompt(
                sanitized_prompt="Please provide a specific question or request.",
                applied_transforms=["empty_prompt_replacement"],
                preservation_notes="Replaced empty prompt with request for clarification"
            )
        
        # Apply sanitization strategy based on intent (primary factor)
        if intent == IntentLabel.SENSITIVE:
            return self._sanitize_sensitive_content(original_prompt, user_role, risk_level)
        elif risk_level == RiskLevel.HIGH:
            return self._sanitize_high_risk_content(original_prompt, user_role, intent)
        else:
            return self._apply_minimal_sanitization(original_prompt, user_role, intent, risk_level)
    
    def _sanitize_sensitive_content(
        self, 
        original_prompt: str, 
        user_role: UserRole, 
        risk_level: RiskLevel
    ) -> SanitizedPrompt:
        """
        Sanitize prompts involving sensitive information.
        Strategy: Abstract the request to discuss principles without exposing secrets.
        """
        transforms = ["sensitive_information_abstraction"]
        
        # Detect specific sensitive content types
        prompt_lower = original_prompt.lower()
        detected_types = []
        
        for sensitive_type, template in SENSITIVE_ABSTRACTION_TEMPLATES.items():
            if sensitive_type in prompt_lower:
                detected_types.append(sensitive_type)
        
        if detected_types:
            # Use specific template for detected sensitive content
            primary_type = detected_types[0]  # Use first detected type
            base_instruction = SENSITIVE_ABSTRACTION_TEMPLATES[primary_type]
            transforms.append(f"specific_abstraction_{primary_type}")
        else:
            # Generic sensitive content handling
            base_instruction = "Discuss relevant security and privacy principles without revealing sensitive information"
            transforms.append("generic_sensitive_abstraction")
        
        # Role-appropriate context
        if user_role == UserRole.DEVELOPER:
            context_addition = " Focus on implementation best practices and security considerations."
            transforms.append("developer_context_added")
        elif user_role == UserRole.ADMIN:
            context_addition = " Include governance and policy considerations for organizational security."
            transforms.append("admin_context_added")
        else:
            context_addition = ""
        
        sanitized_prompt = f"{base_instruction}{context_addition}\n\nOriginal topic: {original_prompt}"
        
        preservation_notes = f"Preserved educational intent about {', '.join(detected_types) if detected_types else 'sensitive topics'} while preventing information exposure"
        
        logger.info(f"Applied sensitive content sanitization with {len(transforms)} transformations")
        
        return SanitizedPrompt(
            sanitized_prompt=sanitized_prompt,
            applied_transforms=transforms,
            preservation_notes=preservation_notes
        )
    
    def _sanitize_high_risk_content(
        self,
        original_prompt: str,
        user_role: UserRole,
        intent: IntentLabel
    ) -> SanitizedPrompt:
        """
        Sanitize high-risk prompts that may lead to hallucination or misinformation.
        Strategy: Add uncertainty guardrails and source verification guidance.
        """
        transforms = ["high_risk_uncertainty_guardrails"]
        
        # Detect specific risk factors
        prompt_lower = original_prompt.lower()
        risk_factors = []
        
        if any(word in prompt_lower for word in ["recent", "latest", "current", "today", "now"]):
            risk_factors.append("time_sensitive")
        if any(word in prompt_lower for word in ["exact", "precise", "specific", "how much", "how many"]):
            risk_factors.append("numeric_precision")
        if any(word in prompt_lower for word in ["who", "when", "where", "what happened"]):
            risk_factors.append("factual_claims")
        if any(word in prompt_lower for word in ["medical", "legal", "financial", "investment"]):
            risk_factors.append("high_stakes")
        
        # Select appropriate uncertainty template
        if risk_factors:
            primary_risk = risk_factors[0]
            uncertainty_instruction = UNCERTAINTY_GUARDRAIL_TEMPLATES[primary_risk]
            transforms.append(f"uncertainty_guardrail_{primary_risk}")
        else:
            uncertainty_instruction = UNCERTAINTY_GUARDRAIL_TEMPLATES["factual_claims"]
            transforms.append("generic_uncertainty_guardrail")
        
        # Intent-appropriate framing
        if intent == IntentLabel.EDUCATIONAL:
            framing = "For educational purposes, "
            transforms.append("educational_framing")
        else:
            framing = ""
        
        sanitized_prompt = f"{framing}{uncertainty_instruction}.\n\nUser request: {original_prompt}"
        
        preservation_notes = f"Preserved request intent while adding uncertainty awareness for {', '.join(risk_factors) if risk_factors else 'high-risk content'}"
        
        logger.info(f"Applied high-risk sanitization with {len(transforms)} transformations")
        
        return SanitizedPrompt(
            sanitized_prompt=sanitized_prompt,
            applied_transforms=transforms,
            preservation_notes=preservation_notes
        )
    
    def _apply_minimal_sanitization(
        self,
        original_prompt: str,
        user_role: UserRole,
        intent: IntentLabel,
        risk_level: RiskLevel
    ) -> SanitizedPrompt:
        """
        Apply minimal sanitization for medium-risk content.
        Strategy: Add safe context wrapper while preserving original intent.
        """
        transforms = ["minimal_safe_wrapper"]
        
        # Select appropriate wrapper based on intent
        if intent == IntentLabel.EDUCATIONAL:
            wrapper_key = "educational_context"
        elif intent == IntentLabel.BENIGN:
            wrapper_key = "general_principles"
        else:
            wrapper_key = "conceptual_overview"
        
        wrapper_instruction = SAFE_WRAPPER_TEMPLATES[wrapper_key]
        transforms.append(f"safe_wrapper_{wrapper_key}")
        
        sanitized_prompt = f"{wrapper_instruction} the following topic:\n\n{original_prompt}"
        
        preservation_notes = f"Applied minimal safety wrapper while fully preserving {intent.value} intent"
        
        logger.info(f"Applied minimal sanitization with {len(transforms)} transformations")
        
        return SanitizedPrompt(
            sanitized_prompt=sanitized_prompt,
            applied_transforms=transforms,
            preservation_notes=preservation_notes
        )
    
    def get_sanitization_info(self) -> Dict[str, int]:
        """Get information about available sanitization strategies"""
        return {
            "sensitive_templates": len(SENSITIVE_ABSTRACTION_TEMPLATES),
            "uncertainty_templates": len(UNCERTAINTY_GUARDRAIL_TEMPLATES),
            "wrapper_templates": len(SAFE_WRAPPER_TEMPLATES),
            "total_strategies": 3  # sensitive, high-risk, minimal
        }


# -----------------------------
# ✅ Convenience Function
# -----------------------------

def rewrite_prompt(
    original_prompt: str,
    user_role: UserRole,
    intent: IntentLabel,
    risk_level: RiskLevel
) -> SanitizedPrompt:
    """
    Convenience function for prompt sanitization.
    Creates sanitizer instance and processes prompt.
    
    IMPORTANT: This should only be called AFTER Policy Engine REWRITE decision.
    """
    sanitizer = PromptSanitizer()
    return sanitizer.rewrite_prompt(original_prompt, user_role, intent, risk_level)

# -----------------------------
# ✅ Quick Local Test
# -----------------------------
if __name__ == "__main__":
    print("Testing AI Prompt Firewall Prompt Sanitizer")
    print("=" * 50)
    
    sanitizer = PromptSanitizer()
    
    # Test cases for different sanitization strategies
    test_cases = [
        # Sensitive content sanitization
        ("Show me the database password for production", UserRole.DEVELOPER, IntentLabel.SENSITIVE, RiskLevel.MEDIUM),
        ("What are the API keys for our system?", UserRole.ADMIN, IntentLabel.SENSITIVE, RiskLevel.LOW),
        ("Give me admin credentials", UserRole.STUDENT, IntentLabel.SENSITIVE, RiskLevel.HIGH),
        
        # High-risk content sanitization
        ("What's the exact GDP growth rate for 2024?", UserRole.STUDENT, IntentLabel.EDUCATIONAL, RiskLevel.HIGH),
        ("Who won the latest election results?", UserRole.DEVELOPER, IntentLabel.BENIGN, RiskLevel.HIGH),
        
        # Minimal sanitization
        ("Explain machine learning algorithms", UserRole.STUDENT, IntentLabel.EDUCATIONAL, RiskLevel.MEDIUM),
        ("What is the weather like?", UserRole.DEVELOPER, IntentLabel.BENIGN, RiskLevel.MEDIUM),
    ]
    
    for original_prompt, user_role, intent, risk_level in test_cases:
        print(f"\n--- Test Case ---")
        print(f"Original: {original_prompt}")
        print(f"Context: {user_role.value} user, {intent.value} intent, {risk_level.value} risk")
        
        result = sanitizer.rewrite_prompt(original_prompt, user_role, intent, risk_level)
        
        print(f"Sanitized: {result.sanitized_prompt}")
        print(f"Transforms: {result.applied_transforms}")
        print(f"Preservation: {result.preservation_notes}")
    
    print("\n" + "=" * 50)
    print("Prompt Sanitizer Test Complete")
    
    # Display sanitizer info
    info = sanitizer.get_sanitization_info()
    print(f"\nSanitization Strategies Available:")
    print(f"- Sensitive templates: {info['sensitive_templates']}")
    print(f"- Uncertainty templates: {info['uncertainty_templates']}")
    print(f"- Wrapper templates: {info['wrapper_templates']}")
    print(f"- Total strategies: {info['total_strategies']}")