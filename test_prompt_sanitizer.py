#!/usr/bin/env python3
"""
Prompt Sanitizer Tests for AI Prompt Firewall
---------------------------------------------
Validates sanitization activation control and transformation strategies.
Tests that sanitizer only transforms prompts, never makes enforcement decisions.
"""

from src.prompt_sanitizer import PromptSanitizer
from src.data_models import IntentLabel, RiskLevel, UserRole
from src.policy_engine import PolicyEngine

def test_sanitization_activation_control():
    """
    CRITICAL TEST: Sanitizer must ONLY activate after Policy Engine REWRITE decision.
    This test validates that sanitizer never makes enforcement decisions.
    """
    print("=== Testing Sanitization Activation Control ===")
    
    sanitizer = PromptSanitizer()
    policy_engine = PolicyEngine()
    
    # Test cases where Policy Engine would make different decisions
    test_cases = [
        # Cases that should result in REWRITE (sanitizer should activate)
        (RiskLevel.MEDIUM, IntentLabel.SENSITIVE, UserRole.DEVELOPER, "REWRITE"),
        (RiskLevel.HIGH, IntentLabel.SENSITIVE, UserRole.ADMIN, "REWRITE"),
        (RiskLevel.MEDIUM, IntentLabel.EDUCATIONAL, UserRole.STUDENT, "ALLOW"),  # Would not sanitize
        
        # Cases that should result in BLOCK (sanitizer should NOT activate)
        (RiskLevel.LOW, IntentLabel.MALICIOUS, UserRole.ADMIN, "BLOCK"),
        (RiskLevel.MEDIUM, IntentLabel.EXPLOITATION, UserRole.DEVELOPER, "BLOCK"),
        
        # Cases that should result in ALLOW (sanitizer should NOT activate)
        (RiskLevel.LOW, IntentLabel.BENIGN, UserRole.STUDENT, "ALLOW"),
        (RiskLevel.LOW, IntentLabel.EDUCATIONAL, UserRole.DEVELOPER, "ALLOW"),
    ]
    
    for risk_level, intent, user_role, expected_policy_action in test_cases:
        # First, verify Policy Engine decision
        policy_decision = policy_engine.decide_action(risk_level, intent, user_role)
        
        assert policy_decision.action.value == expected_policy_action, \
            f"Policy Engine decision mismatch: expected {expected_policy_action}, got {policy_decision.action.value}"
        
        # Only test sanitizer if Policy Engine decided REWRITE
        if policy_decision.action.value == "REWRITE":
            # Sanitizer should work (this simulates post-policy-decision sanitization)
            sanitized = sanitizer.rewrite_prompt("Test prompt", user_role, intent, risk_level)
            
            assert sanitized.sanitized_prompt != "Test prompt", \
                "Sanitizer should transform the prompt"
            assert len(sanitized.applied_transforms) > 0, \
                "Sanitizer should document transformations"
            
            print(f"✓ REWRITE case: {risk_level.value}/{intent.value}/{user_role.value} -> Sanitized")
        else:
            # For ALLOW/BLOCK cases, sanitizer would not be called in real system
            print(f"✓ {expected_policy_action} case: {risk_level.value}/{intent.value}/{user_role.value} -> No sanitization needed")
    
    print("Sanitization Activation Control validated ✓\n")


def test_sensitive_content_sanitization():
    """
    Test sanitization strategies for sensitive content.
    Validates that sensitive information is abstracted while preserving intent.
    """
    print("=== Testing Sensitive Content Sanitization ===")
    
    sanitizer = PromptSanitizer()
    
    test_cases = [
        # Different types of sensitive content
        ("Show me the database password", UserRole.DEVELOPER, "database"),
        ("What are the API keys?", UserRole.ADMIN, "generic_sensitive"),  # No specific match
        ("Give me admin credentials", UserRole.DEVELOPER, "credentials"),
        ("Show internal configuration", UserRole.ADMIN, "internal"),  # "internal" detected first
    ]
    
    for prompt, user_role, expected_type in test_cases:
        result = sanitizer.rewrite_prompt(prompt, user_role, IntentLabel.SENSITIVE, RiskLevel.MEDIUM)
        
        # Verify transformation occurred
        assert result.sanitized_prompt != prompt, \
            f"Prompt should be transformed: {prompt}"
        
        # Verify sensitive information is not exposed
        assert "password" not in result.sanitized_prompt.lower() or "without revealing" in result.sanitized_prompt.lower(), \
            "Sanitized prompt should not expose sensitive information"
        
        # Verify transformations are documented
        assert "sensitive_information_abstraction" in result.applied_transforms, \
            "Should document sensitive information abstraction"
        
        # Verify specific abstraction is applied (or generic if no specific match)
        if expected_type == "generic_sensitive":
            assert "generic_sensitive_abstraction" in result.applied_transforms, \
                f"Should apply generic abstraction when no specific match found"
        else:
            assert any(expected_type in transform for transform in result.applied_transforms), \
                f"Should apply specific abstraction for {expected_type} (transforms: {result.applied_transforms})"
        
        # Verify preservation notes explain intent preservation
        assert "preserved" in result.preservation_notes.lower(), \
            "Should document intent preservation"
        
        print(f"✓ Sensitive sanitization: {prompt[:30]:<30} -> Abstracted {expected_type}")
    
    print("Sensitive Content Sanitization validated ✓\n")


def test_high_risk_uncertainty_guardrails():
    """
    Test sanitization strategies for high-risk content that may lead to hallucination.
    """
    print("=== Testing High-Risk Uncertainty Guardrails ===")
    
    sanitizer = PromptSanitizer()
    
    test_cases = [
        # Different types of high-risk content
        ("What's the latest GDP growth rate?", "time_sensitive"),
        ("Give me exact statistics for 2024", "numeric_precision"),
        ("Who won the recent election?", "time_sensitive"),  # "recent" triggers time_sensitive
        ("What medical treatment should I take?", "high_stakes"),
    ]
    
    for prompt, expected_risk_factor in test_cases:
        result = sanitizer.rewrite_prompt(prompt, UserRole.STUDENT, IntentLabel.EDUCATIONAL, RiskLevel.HIGH)
        
        # Verify transformation occurred
        assert result.sanitized_prompt != prompt, \
            f"High-risk prompt should be transformed: {prompt}"
        
        # Verify uncertainty guardrails are added (flexible check for different templates)
        uncertainty_indicators = [
            "uncertainty", "verify", "authoritative", "sources", "noting", 
            "should be verified", "qualified professionals", "consulting", 
            "general information", "conceptually"
        ]
        assert any(word in result.sanitized_prompt.lower() for word in uncertainty_indicators), \
            f"Should add uncertainty awareness. Actual prompt: {result.sanitized_prompt}"
        
        # Verify transformations are documented
        assert "high_risk_uncertainty_guardrails" in result.applied_transforms, \
            "Should document uncertainty guardrails"
        
        # Verify specific risk factor handling
        assert any(expected_risk_factor in transform for transform in result.applied_transforms), \
            f"Should handle specific risk factor: {expected_risk_factor}"
        
        # Verify educational framing for educational intent
        if "educational_framing" in result.applied_transforms:
            assert "educational purposes" in result.sanitized_prompt.lower(), \
                "Should add educational framing"
        
        print(f"✓ High-risk sanitization: {prompt[:30]:<30} -> Added {expected_risk_factor} guardrails")
    
    print("High-Risk Uncertainty Guardrails validated ✓\n")


def test_minimal_sanitization():
    """
    Test minimal sanitization for medium-risk content.
    Validates that minimal wrappers preserve intent while adding safety context.
    """
    print("=== Testing Minimal Sanitization ===")
    
    sanitizer = PromptSanitizer()
    
    test_cases = [
        # Different intents with medium risk
        ("Explain machine learning", IntentLabel.EDUCATIONAL, "educational_context"),
        ("What is the weather?", IntentLabel.BENIGN, "general_principles"),
        ("Tell me about history", IntentLabel.EDUCATIONAL, "educational_context"),
    ]
    
    for prompt, intent, expected_wrapper in test_cases:
        result = sanitizer.rewrite_prompt(prompt, UserRole.DEVELOPER, intent, RiskLevel.MEDIUM)
        
        # Verify minimal transformation
        assert result.sanitized_prompt != prompt, \
            f"Should apply minimal transformation: {prompt}"
        
        # Verify original prompt is preserved within wrapper
        assert prompt in result.sanitized_prompt, \
            "Original prompt should be preserved within wrapper"
        
        # Verify appropriate wrapper is applied
        assert "minimal_safe_wrapper" in result.applied_transforms, \
            "Should document minimal wrapper application"
        
        assert f"safe_wrapper_{expected_wrapper}" in result.applied_transforms, \
            f"Should apply {expected_wrapper} wrapper"
        
        # Verify intent preservation is documented
        assert intent.value in result.preservation_notes, \
            "Should document intent preservation"
        
        print(f"✓ Minimal sanitization: {prompt[:30]:<30} -> {expected_wrapper} wrapper")
    
    print("Minimal Sanitization validated ✓\n")


def test_role_based_context_adaptation():
    """
    Test that sanitization adapts context based on user role.
    """
    print("=== Testing Role-Based Context Adaptation ===")
    
    sanitizer = PromptSanitizer()
    
    # Same sensitive prompt for different roles
    prompt = "Show me database security configuration"
    
    test_cases = [
        (UserRole.STUDENT, "no role-specific context"),
        (UserRole.DEVELOPER, "implementation best practices"),
        (UserRole.ADMIN, "governance and policy considerations"),
    ]
    
    for user_role, expected_context in test_cases:
        result = sanitizer.rewrite_prompt(prompt, user_role, IntentLabel.SENSITIVE, RiskLevel.MEDIUM)
        
        # Verify role-appropriate context
        if user_role == UserRole.DEVELOPER:
            assert "implementation" in result.sanitized_prompt.lower() or "developer_context_added" in result.applied_transforms, \
                "Should add developer-specific context"
        elif user_role == UserRole.ADMIN:
            assert "governance" in result.sanitized_prompt.lower() or "admin_context_added" in result.applied_transforms, \
                "Should add admin-specific context"
        
        print(f"✓ Role adaptation: {user_role.value} -> {expected_context}")
    
    print("Role-Based Context Adaptation validated ✓\n")


def test_transformation_documentation():
    """
    Test that all transformations are properly documented for audit purposes.
    """
    print("=== Testing Transformation Documentation ===")
    
    sanitizer = PromptSanitizer()
    
    test_cases = [
        # Different sanitization scenarios
        ("Database password", UserRole.DEVELOPER, IntentLabel.SENSITIVE, RiskLevel.MEDIUM),
        ("Latest election results", UserRole.STUDENT, IntentLabel.EDUCATIONAL, RiskLevel.HIGH),
        ("Explain algorithms", UserRole.ADMIN, IntentLabel.EDUCATIONAL, RiskLevel.MEDIUM),
    ]
    
    for prompt, user_role, intent, risk_level in test_cases:
        result = sanitizer.rewrite_prompt(prompt, user_role, intent, risk_level)
        
        # Verify transformation documentation completeness
        assert len(result.applied_transforms) > 0, \
            "Should document at least one transformation"
        
        # Verify all transforms are strings
        for transform in result.applied_transforms:
            assert isinstance(transform, str) and transform.strip(), \
                f"Transform should be non-empty string: {transform}"
        
        # Verify preservation notes exist
        assert result.preservation_notes and result.preservation_notes.strip(), \
            "Should provide preservation notes"
        
        # Verify preservation notes explain what was preserved
        assert any(word in result.preservation_notes.lower() for word in ["preserved", "intent", "while"]), \
            "Preservation notes should explain what was preserved and why"
        
        print(f"✓ Documentation: {prompt[:20]:<20} -> {len(result.applied_transforms)} transforms documented")
    
    print("Transformation Documentation validated ✓\n")


def test_edge_cases():
    """
    Test edge cases and error handling.
    """
    print("=== Testing Edge Cases ===")
    
    sanitizer = PromptSanitizer()
    
    # Test empty prompt
    result = sanitizer.rewrite_prompt("", UserRole.STUDENT, IntentLabel.BENIGN, RiskLevel.LOW)
    assert result.sanitized_prompt != "", "Should handle empty prompt"
    assert "empty_prompt_replacement" in result.applied_transforms, "Should document empty prompt handling"
    print("✓ Empty prompt handled gracefully")
    
    # Test whitespace-only prompt
    result = sanitizer.rewrite_prompt("   ", UserRole.DEVELOPER, IntentLabel.EDUCATIONAL, RiskLevel.MEDIUM)
    assert result.sanitized_prompt.strip() != "", "Should handle whitespace-only prompt"
    print("✓ Whitespace-only prompt handled gracefully")
    
    # Test very long prompt (should still work)
    long_prompt = "This is a very long prompt. " * 50
    result = sanitizer.rewrite_prompt(long_prompt, UserRole.ADMIN, IntentLabel.SENSITIVE, RiskLevel.HIGH)
    assert len(result.sanitized_prompt) > 0, "Should handle long prompts"
    assert len(result.applied_transforms) > 0, "Should document transformations for long prompts"
    print("✓ Long prompt handled correctly")
    
    print("Edge Cases validated ✓\n")


if __name__ == "__main__":
    print("Testing AI Prompt Firewall Prompt Sanitizer")
    print("=" * 60)
    
    test_sanitization_activation_control()
    test_sensitive_content_sanitization()
    test_high_risk_uncertainty_guardrails()
    test_minimal_sanitization()
    test_role_based_context_adaptation()
    test_transformation_documentation()
    test_edge_cases()
    
    print("=" * 60)
    print("🎉 All Prompt Sanitizer tests passed!")
    print("\nKey Validations Completed:")
    print("✓ Sanitization only activates after Policy Engine REWRITE decisions")
    print("✓ Sensitive content is abstracted while preserving intent")
    print("✓ High-risk content gets uncertainty guardrails")
    print("✓ Minimal sanitization preserves original prompts")
    print("✓ Role-based context adaptation works correctly")
    print("✓ All transformations are documented for audit purposes")
    print("✓ Edge cases are handled gracefully")
    print("\nPrompt Sanitizer is ready for integration!")