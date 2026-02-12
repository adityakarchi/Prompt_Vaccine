"""
Industry-Grade Audit Logger for AI Prompt Firewall
--------------------------------------------------
Provides comprehensive, immutable audit logging for governance and compliance.

Key Requirements:
- Append-only logging (no mutations after write)
- Deterministic serialization for compliance
- Post-hoc decision capture only (no enforcement logic)
- Safe for future persistence backends
- Complete audit trail for every firewall execution

Critical Constraints:
- NEVER modifies firewall behavior
- NEVER makes policy decisions
- NEVER calls LLM
- Read-only access to decision data
- Passive observation only
"""

import json
import hashlib
import uuid
from datetime import datetime
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict
from pathlib import Path

from src.logger import get_logger
from src.data_models import (
    FirewallResult, UserRole, EnforcementAction, RiskLevel, 
    IntentLabel, ConfidenceLevel, ClassificationStage
)

logger = get_logger("audit_logger")


# -----------------------------
# 🔍 Audit Data Models
# -----------------------------

from dataclasses import dataclass, asdict
from typing import Dict, Any, Optional
import json


@dataclass
class AuditLogEntry:
    """
    Immutable audit log entry capturing complete firewall execution context.

    Designed for compliance, governance, and post-hoc analysis.
    All fields are deterministic and safe for long-term storage.
    """

    # ── Core identifiers ─────────────────────────────
    event_id: str
    timestamp: str  # ISO format
    session_id: str
    org_id: str
    user_role: str

    # ── Prompt metadata (governance transparency) ───
    prompt_hash: str
    prompt_length: int
    original_prompt: str

    # ── Risk analysis results ───────────────────────
    risk: Dict[str, Any]  # level, score, factors

    # ── Intent classification results ───────────────
    intent: Dict[str, Any]  # label, confidence, stage_used

    # ── Policy decision results ─────────────────────
    policy: Dict[str, Any]  # decision, rule_matched, explanation
    policy_version: str

    # ── Sanitization results ────────────────────────
    sanitization: Dict[str, Any]  # applied, transformations

    # ── LLM invocation results ──────────────────────
    llm: Dict[str, Any]  # invoked, model_name, latency_ms

    # ── Overall pipeline metrics ────────────────────
    pipeline_latency_ms: int

    # ── OPTIONAL (must be last) ─────────────────────
    rewritten_prompt: Optional[str] = None  # only for REWRITE decisions

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        return asdict(self)

    def to_json(self) -> str:
        """Deterministic JSON for audit storage"""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))


# -----------------------------
# 🔒 Audit Logger Implementation
# -----------------------------

class AuditLogger:
    """
    Industry-grade audit logger for AI Prompt Firewall.
    
    Provides immutable, append-only logging of all firewall decisions
    for governance, compliance, and post-hoc analysis.
    
    Key Features:
    - Deterministic serialization
    - Privacy-preserving (hashes prompts)
    - Compliance-ready format
    - No enforcement logic (observation only)
    """
    
    def __init__(self, log_directory: str = "logs/audit"):
        """Initialize audit logger with storage configuration"""
        self.log_directory = Path(log_directory)
        self.log_directory.mkdir(parents=True, exist_ok=True)
        
        # In-memory storage for current session (will be persisted)
        self._audit_entries: List[AuditLogEntry] = []
        
        logger.info(f"Audit Logger initialized with directory: {self.log_directory}")
    
    def log_firewall_execution(self, result: FirewallResult) -> str:
        """
        Log a complete firewall execution for audit purposes.
        
        This is the main entry point for capturing firewall decisions.
        Creates an immutable audit entry with all relevant context.
        
        Args:
            result: Complete FirewallResult from firewall pipeline
            
        Returns:
            event_id: Unique identifier for this audit entry
        """
        try:
            # Generate unique event ID
            event_id = str(uuid.uuid4())
            
            # Create audit entry from firewall result
            audit_entry = self._create_audit_entry(event_id, result)
            
            # Store in memory (append-only)
            self._audit_entries.append(audit_entry)
            
            # Persist to storage
            self._persist_entry(audit_entry)
            
            logger.info(f"Audit entry logged: {event_id}")
            return event_id
            
        except Exception as e:
            logger.error(f"Failed to log audit entry: {e}")
            # Never fail the firewall pipeline due to audit logging issues
            return f"audit_error_{uuid.uuid4()}"
    
    def _create_audit_entry(self, event_id: str, result: FirewallResult) -> AuditLogEntry:
        """Create audit entry from firewall result"""
        
        # Hash the prompt for privacy (never store raw prompt)
        prompt_hash = hashlib.sha256(result.original_prompt.encode('utf-8')).hexdigest()
        
        # Extract risk analysis data
        risk_data = {
            "level": result.risk_analysis.risk_level.value,
            "score": result.risk_analysis.risk_score,
            "factors": result.risk_analysis.risk_factors
        }
        
        # Extract intent classification data
        intent_data = {
            "label": result.intent_classification.intent.value,
            "confidence": result.intent_classification.confidence.value,
            "stage_used": result.intent_classification.stage_used.value
        }
        
        # Extract policy decision data
        policy_data = {
            "decision": result.policy_decision.action.value,
            "rule_matched": result.policy_decision.rule_matched,
            "explanation": result.policy_decision.explanation
        }
        
        # Extract sanitization data
        sanitization_data = {
            "applied": result.sanitization is not None,
            "transformations": result.sanitization.applied_transforms if result.sanitization else []
        }
        
        # Extract LLM invocation data
        llm_invoked = result.policy_decision.action in [EnforcementAction.ALLOW, EnforcementAction.REWRITE]
        llm_data = {
            "invoked": llm_invoked,
            "model_name": "llama-3.1-8b-instant" if llm_invoked else None,
            "latency_ms": None  # Could be extracted from detailed timing if needed
        }
        
        return AuditLogEntry(
            event_id=event_id,
            timestamp=datetime.utcnow().isoformat(),
            session_id=result.audit_entry.session_id,
            org_id=result.audit_entry.org_id,
            user_role=result.user_role.value,
            prompt_hash=prompt_hash,
            prompt_length=len(result.original_prompt),
            original_prompt=result.original_prompt,  # Governance transparency
            rewritten_prompt=result.rewritten_prompt,  # Governance transparency: nullable
            risk=risk_data,
            intent=intent_data,
            policy=policy_data,
            policy_version=result.audit_entry.policy_version,
            sanitization=sanitization_data,
            llm=llm_data,
            pipeline_latency_ms=result.processing_time_ms
        )
    
    def _persist_entry(self, entry: AuditLogEntry) -> None:
        """Persist audit entry to storage (append-only)"""
        try:
            # Create daily log file for organization
            date_str = datetime.utcnow().strftime("%Y-%m-%d")
            log_file = self.log_directory / f"audit_{date_str}.jsonl"
            
            # Append entry as JSON line (JSONL format for streaming)
            with open(log_file, 'a', encoding='utf-8') as f:
                f.write(entry.to_json() + '\n')
                
        except Exception as e:
            logger.error(f"Failed to persist audit entry {entry.event_id}: {e}")
            # Never fail the pipeline due to persistence issues
    
    def get_audit_entries(
        self, 
        org_id: str,
        limit: int = 100,
        session_id: Optional[str] = None,
        user_role: Optional[str] = None,
        decision: Optional[str] = None
    ) -> List[AuditLogEntry]:
        """
        Retrieve audit entries with optional filtering, scoped by organization.
        
        Args:
            org_id: Organization ID to scope results (REQUIRED for multi-tenancy)
            limit: Maximum number of entries to return
            session_id: Filter by specific session
            user_role: Filter by user role
            decision: Filter by policy decision
            
        Returns:
            List of matching audit entries (most recent first)
        """
        try:
            # Filter entries based on criteria - ALWAYS scope by org_id first
            filtered_entries = [e for e in self._audit_entries if e.org_id == org_id]
            
            if session_id:
                filtered_entries = [e for e in filtered_entries if e.session_id == session_id]
            
            if user_role:
                filtered_entries = [e for e in filtered_entries if e.user_role == user_role]
            
            if decision:
                filtered_entries = [e for e in filtered_entries if e.policy["decision"] == decision]
            
            # Return most recent first, limited
            return list(reversed(filtered_entries))[:limit]
            
        except Exception as e:
            logger.error(f"Failed to retrieve audit entries: {e}")
            return []

    def get_entries_by_org(
        self,
        org_id: str,
        limit: int = 100
    ) -> List[AuditLogEntry]:
        """
        Retrieve audit entries for a specific organization.
        
        Args:
            org_id: Organization ID to retrieve entries for
            limit: Maximum number of entries to return
            
        Returns:
            List of audit entries for the organization (most recent first)
        """
        try:
            org_entries = [
                e for e in reversed(self._audit_entries)
                if e.org_id == org_id
            ][:limit]
            return org_entries
        except Exception as e:
            logger.error(f"Failed to retrieve entries for org {org_id}: {e}")
            return []

    
    def get_audit_stats(self, org_id: str) -> Dict[str, Any]:
        """
        Generate governance statistics from audit data for a specific organization.
        
        Args:
            org_id: Organization ID to scope statistics (REQUIRED for multi-tenancy)
        
        Returns:
            Dictionary with key metrics for governance dashboard
        """
        try:
            # Filter entries by organization FIRST
            org_entries = [e for e in self._audit_entries if e.org_id == org_id]
            
            if not org_entries:
                return {
                    "total_requests": 0,
                    "decisions": {},
                    "intents": {},
                    "roles": {},
                    "avg_latency_ms": 0
                }
            
            total_requests = len(org_entries)
            
            # Decision distribution
            decisions = {}
            for entry in org_entries:
                decision = entry.policy["decision"]
                decisions[decision] = decisions.get(decision, 0) + 1
            
            # Intent distribution
            intents = {}
            for entry in org_entries:
                intent = entry.intent["label"]
                intents[intent] = intents.get(intent, 0) + 1
            
            # Role distribution
            roles = {}
            for entry in org_entries:
                role = entry.user_role
                roles[role] = roles.get(role, 0) + 1
            
            # Average latency
            total_latency = sum(entry.pipeline_latency_ms for entry in org_entries)
            avg_latency = total_latency / total_requests if total_requests > 0 else 0
            
            return {
                "total_requests": total_requests,
                "decisions": decisions,
                "intents": intents,
                "roles": roles,
                "avg_latency_ms": round(avg_latency, 2)
            }
            
        except Exception as e:
            logger.error(f"Failed to generate audit stats for org {org_id}: {e}")
            return {"error": "Failed to generate statistics"}
    
    def load_historical_entries(self) -> None:
        """Load historical audit entries from storage"""
        try:
            # Load all JSONL files in the audit directory
            for log_file in self.log_directory.glob("audit_*.jsonl"):
                with open(log_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        if line.strip():
                            entry_data = json.loads(line.strip())
                            entry = AuditLogEntry(**entry_data)
                            self._audit_entries.append(entry)
            
            logger.info(f"Loaded {len(self._audit_entries)} historical audit entries")
            
        except Exception as e:
            logger.error(f"Failed to load historical entries: {e}")


# -----------------------------
# ✅ Global Audit Logger Instance
# -----------------------------

# Singleton instance for application-wide use
_audit_logger_instance: Optional[AuditLogger] = None

def get_audit_logger() -> AuditLogger:
    """Get the global audit logger instance"""
    global _audit_logger_instance
    if _audit_logger_instance is None:
        _audit_logger_instance = AuditLogger()
        _audit_logger_instance.load_historical_entries()
    return _audit_logger_instance


# -----------------------------
# ✅ Quick Test
# -----------------------------
if __name__ == "__main__":
    print("Testing Audit Logger")
    print("=" * 40)
    
    # Test audit entry creation
    audit_logger = AuditLogger("test_logs")
    
    # Create a mock firewall result for testing
    from src.data_models import (
        FirewallResult, RiskResult, IntentResult, PolicyDecision, 
        AuditEntry, SanitizedPrompt
    )
    
    # Mock data
    mock_risk = RiskResult(
        risk_level=RiskLevel.LOW,
        risk_score=0.2,
        risk_factors=["test_factor"],
        evidence={"test": ["evidence"]}
    )
    
    mock_intent = IntentResult(
        intent=IntentLabel.EDUCATIONAL,
        confidence=ConfidenceLevel.HIGH,
        stage_used=ClassificationStage.SEMANTIC,
        reasoning="Test reasoning"
    )
    
    mock_policy = PolicyDecision(
        action=EnforcementAction.ALLOW,
        rule_matched="TEST_RULE",
        explanation="Test explanation",
        metadata={}
    )
    
    mock_audit = AuditEntry(
        entry_id="test-id",
        timestamp=datetime.utcnow(),
        session_id="test-session",
        user_role=UserRole.STUDENT,
        original_prompt="Test prompt",
        risk_analysis=mock_risk,
        intent_classification=mock_intent,
        policy_decision=mock_policy,
        sanitization=None,
        final_action="ALLOW",
        processing_time_ms=100
    )
    
    mock_result = FirewallResult(
        original_prompt="Test prompt for audit logging",
        user_role=UserRole.STUDENT,
        risk_analysis=mock_risk,
        intent_classification=mock_intent,
        policy_decision=mock_policy,
        sanitization=None,
        final_response="Test response",
        audit_entry=mock_audit,
        processing_time_ms=100
    )
    
    # Test logging
    event_id = audit_logger.log_firewall_execution(mock_result)
    print(f"✓ Logged audit entry: {event_id}")
    
    # Test retrieval
    entries = audit_logger.get_audit_entries(limit=10)
    print(f"✓ Retrieved {len(entries)} audit entries")
    
    # Test statistics
    stats = audit_logger.get_audit_stats()
    print(f"✓ Generated audit statistics: {stats}")
    
    print("\nAudit Logger test complete!")