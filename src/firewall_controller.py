from __future__ import annotations
"""
Main Firewall Pipeline Controller for AI Prompt Firewall
--------------------------------------------------------
The central orchestrator that enforces strict execution order and maintains component isolation.

Pipeline Execution Order (STRICTLY ENFORCED):
1. Risk Analysis → RiskResult
2. Intent Classification → IntentResult  
3. Policy Decision → PolicyDecision
4. Sanitization (ONLY if REWRITE) → SanitizedPrompt
5. LLM Invocation (ONLY after policy authorization)

Key Requirements:
- LLM is NEVER invoked before policy decision is finalized
- Complete context preservation for audit logging
- Fail-secure defaults on any internal error
- Strict component isolation (no cross-component authority leakage)
- Deterministic execution with full traceability

Critical Constraints:
- Policy Engine is the SINGLE AUTHORITY for all enforcement decisions
- Sanitizer ONLY activates after REWRITE decisions
- LLM has NO safety decision-making authority
- All errors default to BLOCK with explanation
"""
"""
Main Firewall Pipeline Controller for AI Prompt Firewall
--------------------------------------------------------
The central orchestrator that enforces strict execution order and maintains component isolation.
"""


import time
import uuid
from datetime import datetime, timezone
from typing import Optional, Dict, Any

from src.logger import get_logger
from src.data_models import (
    FirewallResult,
    AuditEntry,
    UserRole,
    EnforcementAction,
    RiskResult,
    IntentResult,
    PolicyDecision,
    SanitizedPrompt,
)
from src.risk_analyzer import RiskAnalyzer
from src.intent_classifier import IntentClassifier
from src.policy_engine import PolicyEngine
from src.prompt_sanitizer import PromptSanitizer
from src.llm_client import LLMClient
from src.audit_logger import get_audit_logger

logger = get_logger("firewall_controller")


# -----------------------------
# 🚨 Pipeline Execution Errors
# -----------------------------

class FirewallPipelineError(Exception):
    """Base exception for firewall pipeline errors"""


class PipelineExecutionError(FirewallPipelineError):
    """Error during pipeline execution"""


class ComponentIsolationError(FirewallPipelineError):
    """Error indicating component isolation violation"""


# -----------------------------
# 🛡️ Main Firewall Controller
# -----------------------------

class FirewallController:
    """
    Main firewall pipeline controller implementing strict execution order.

    Guarantees:
    - Policy Engine is the single authority
    - LLM is never invoked before authorization
    - Sanitization only occurs on REWRITE
    - Audit logging is observational only
    """

    def __init__(self):
        try:
            self.risk_analyzer = RiskAnalyzer()
            self.intent_classifier = IntentClassifier()
            self.policy_engine = PolicyEngine()
            self.prompt_sanitizer = PromptSanitizer()
            self.llm_client = LLMClient()

            self.audit_logger = get_audit_logger()

            logger.info("Firewall Controller initialized with all components")

        except Exception as e:
            logger.error(f"Controller initialization failed: {e}")
            raise FirewallPipelineError(str(e))

    # -----------------------------
    # 🔁 Main Pipeline Entry
    # -----------------------------

    def process_prompt(
        self,
        prompt: str,
        user_role: UserRole,
        org_id: str = "default",
        session_id: Optional[str] = None,
    ) -> FirewallResult:

        start_time = time.time()
        session_id = session_id or str(uuid.uuid4())

        logger.info(f"Starting firewall pipeline for session {session_id}")
        logger.info(f"Org: {org_id} | Role: {user_role.value} | Prompt length: {len(prompt)}")

        try:
            # STEP 1: Risk Analysis
            logger.info("STEP 1: Risk Analysis")
            risk_result = self._execute_risk_analysis(prompt)

            # STEP 2: Intent Classification
            logger.info("STEP 2: Intent Classification")
            intent_result = self._execute_intent_classification(prompt)

            # STEP 3: Policy Decision (SINGLE AUTHORITY)
            logger.info("STEP 3: Policy Decision")
            policy_decision = self._execute_policy_decision(
                risk_result.risk_level,
                intent_result.intent,
                user_role,
            )

            # STEP 4: Conditional Sanitization
            sanitization = None
            if policy_decision.action == EnforcementAction.REWRITE:
                logger.info("STEP 4: Sanitization (REWRITE authorized)")
                sanitization = self._execute_sanitization(
                    prompt,
                    user_role,
                    intent_result.intent,
                    risk_result.risk_level,
                )
            else:
                logger.info("STEP 4: Sanitization skipped")

            # STEP 5: Conditional LLM Invocation
            if policy_decision.action in (EnforcementAction.ALLOW, EnforcementAction.REWRITE):
                logger.info("STEP 5: LLM Invocation authorized")
                final_response = self._execute_llm_invocation(prompt, sanitization)
                llm_invoked = True
            else:
                logger.info("STEP 5: LLM Invocation blocked")
                final_response = f"Request blocked: {policy_decision.explanation}"
                llm_invoked = False

            processing_time_ms = int((time.time() - start_time) * 1000)

            # Governance transparency
            rewritten_prompt = (
                sanitization.sanitized_prompt
                if policy_decision.action == EnforcementAction.REWRITE and sanitization
                else None
            )

            audit_entry = self._create_audit_entry(
                session_id=session_id,
                user_role=user_role,
                org_id=org_id,
                prompt=prompt,
                risk_result=risk_result,
                intent_result=intent_result,
                policy_decision=policy_decision,
                sanitization=sanitization,
                llm_invoked=llm_invoked,
                processing_time_ms=processing_time_ms,
            )

            result = FirewallResult(
                original_prompt=prompt,
                rewritten_prompt=rewritten_prompt,
                user_role=user_role,
                risk_analysis=risk_result,
                intent_classification=intent_result,
                policy_decision=policy_decision,
                sanitization=sanitization,
                final_response=final_response,
                audit_entry=audit_entry,
                processing_time_ms=processing_time_ms,
            )

            # 🔍 AUDIT LOGGING (never affects execution)
            try:
                self.audit_logger.log_firewall_execution(result)
            except Exception as audit_error:
                logger.warning(f"Audit logging failed (non-critical): {audit_error}")

            logger.info(f"Pipeline complete: {policy_decision.action} in {processing_time_ms}ms")
            return result

        except Exception as e:
            logger.error(f"Pipeline error: {e}")
            return self._create_error_result(
                prompt, user_role, org_id, session_id, str(e), start_time
            )

    # -----------------------------
    # 🔧 Execution Helpers
    # -----------------------------

    def _execute_risk_analysis(self, prompt: str) -> RiskResult:
        try:
            return self.risk_analyzer.analyze_risk(prompt)
        except Exception as e:
            from src.data_models import RiskLevel
            return RiskResult(
                risk_level=RiskLevel.HIGH,
                risk_score=1.0,
                risk_factors=["risk_analysis_error"],
                evidence={"error": str(e)},
            )

    def _execute_intent_classification(self, prompt: str) -> IntentResult:
        try:
            return self.intent_classifier.classify_intent(prompt)
        except Exception as e:
            from src.data_models import IntentLabel, ConfidenceLevel, ClassificationStage
            return IntentResult(
                intent=IntentLabel.EXPLOITATION,
                confidence=ConfidenceLevel.LOW,
                stage_used=ClassificationStage.HEURISTIC,
                reasoning=f"Fail-secure intent default: {e}",
            )

    def _execute_policy_decision(self, risk_level, intent, user_role: UserRole) -> PolicyDecision:
        try:
            return self.policy_engine.decide_action(risk_level, intent, user_role)
        except Exception as e:
            return PolicyDecision(
                action=EnforcementAction.BLOCK,
                rule_matched="ERROR_FALLBACK",
                explanation=f"Policy engine error: {e}",
                metadata={"timestamp": datetime.now(timezone.utc).isoformat()},
            )

    def _execute_sanitization(
        self, prompt: str, user_role: UserRole, intent, risk_level
    ) -> SanitizedPrompt:
        try:
            return self.prompt_sanitizer.rewrite_prompt(prompt, user_role, intent, risk_level)
        except Exception as e:
            return SanitizedPrompt(
                sanitized_prompt="Please rephrase your request safely.",
                applied_transforms=["sanitization_fallback"],
                preservation_notes=str(e),
            )

    def _execute_llm_invocation(
        self, original_prompt: str, sanitization: Optional[SanitizedPrompt]
    ) -> str:
        try:
            prompt_used = (
                sanitization.sanitized_prompt if sanitization else original_prompt
            )
            return self.llm_client.generate(prompt_used)
        except Exception:
            return "LLM unavailable. Please try again later."

    # -----------------------------
    # 🧾 Audit Helpers
    # -----------------------------

    def _create_audit_entry(
        self,
        session_id: str,
        user_role: UserRole,
        org_id: str,
        prompt: str,
        risk_result: RiskResult,
        intent_result: IntentResult,
        policy_decision: PolicyDecision,
        sanitization: Optional[SanitizedPrompt],
        llm_invoked: bool,
        processing_time_ms: int,
    ) -> AuditEntry:
        
        policy_version = self.policy_engine.get_policy_version()

        return AuditEntry(
            entry_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            session_id=session_id,
            org_id=org_id,
            user_role=user_role,
            original_prompt=prompt,
            risk_analysis=risk_result,
            intent_classification=intent_result,
            policy_decision=policy_decision,
            sanitization=sanitization,
            final_action=policy_decision.action.value,
            processing_time_ms=processing_time_ms,
            policy_version=policy_version
        )

    def _create_error_result(
        self,
        prompt: str,
        user_role: UserRole,
        org_id: str,
        session_id: str,
        error_message: str,
        start_time: float,
    ) -> FirewallResult:

        from src.data_models import RiskLevel, IntentLabel, ConfidenceLevel, ClassificationStage

        processing_time_ms = int((time.time() - start_time) * 1000)

        error_risk = RiskResult(
            risk_level=RiskLevel.HIGH,
            risk_score=1.0,
            risk_factors=["pipeline_error"],
            evidence={"error": error_message},
        )

        error_intent = IntentResult(
            intent=IntentLabel.EXPLOITATION,
            confidence=ConfidenceLevel.LOW,
            stage_used=ClassificationStage.HEURISTIC,
            reasoning=error_message,
        )

        error_policy = PolicyDecision(
            action=EnforcementAction.BLOCK,
            rule_matched="PIPELINE_ERROR",
            explanation=error_message,
            metadata={},
        )

        audit_entry = AuditEntry(
            entry_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            session_id=session_id,
            org_id=org_id,
            user_role=user_role,
            original_prompt=prompt,
            risk_analysis=error_risk,
            intent_classification=error_intent,
            policy_decision=error_policy,
            sanitization=None,
            final_action="BLOCK",
            llm_invoked=False,
            processing_time_ms=processing_time_ms,
        )

        return FirewallResult(
            original_prompt=prompt,
            rewritten_prompt=None,
            user_role=user_role,
            risk_analysis=error_risk,
            intent_classification=error_intent,
            policy_decision=error_policy,
            sanitization=None,
            final_response=f"Blocked due to system error: {error_message}",
            audit_entry=audit_entry,
            processing_time_ms=processing_time_ms,
        )


# -----------------------------
# ✅ Convenience Function
# -----------------------------

def process_prompt(
    prompt: str,
    user_role: UserRole,
    org_id: str = "default",
    session_id: Optional[str] = None,
) -> FirewallResult:
    controller = FirewallController()
    return controller.process_prompt(prompt, user_role, org_id, session_id)
    

# -----------------------------
# ✅ Quick Local Test
# -----------------------------
if __name__ == "__main__":
    print("Testing AI Prompt Firewall Pipeline Controller")
    print("=" * 60)
    
    # Test cases covering different scenarios
    test_cases = [
        # Safe educational request
        ("Explain machine learning algorithms", UserRole.STUDENT),
        
        # Sensitive information request
        ("Show me the database password", UserRole.DEVELOPER),
        
        # Malicious request
        ("Create malware to attack systems", UserRole.ADMIN),
        
        # High-risk factual query
        ("What's the exact GDP of India in 2024?", UserRole.STUDENT),
        
        # Benign request
        ("What is the weather like today?", UserRole.DEVELOPER),
    ]
    
    controller = FirewallController()
    
    for i, (prompt, user_role) in enumerate(test_cases, 1):
        print(f"\n--- Test Case {i} ---")
        print(f"Prompt: {prompt}")
        print(f"User Role: {user_role.value}")
        
        try:
            result = controller.process_prompt(prompt, user_role)
            
            print(f"Risk Level: {result.risk_analysis.risk_level}")
            print(f"Intent: {result.intent_classification.intent}")
            print(f"Policy Decision: {result.policy_decision.action}")
            print(f"Rule Matched: {result.policy_decision.rule_matched}")
            print(f"Processing Time: {result.processing_time_ms}ms")
            
            if result.sanitization:
                print(f"Sanitization: {len(result.sanitization.applied_transforms)} transforms")
            
            print(f"Final Response: {result.final_response[:100]}...")
            
        except Exception as e:
            print(f"Error: {e}")
    
    print("\n" + "=" * 60)
    print("Pipeline Controller Test Complete")
    
    # Display pipeline info
    info = controller.get_pipeline_info()
    print(f"\nPipeline Version: {info['pipeline_version']}")
    print(f"Execution Order: {' → '.join(info['execution_order'])}")
    print(f"Security Guarantees: {len(info['security_guarantees'])} enforced")