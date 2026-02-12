# Design Document: AI Prompt Firewall

## Overview

The AI Prompt Firewall is a production-grade governance and access control system that enforces policy-based security decisions for Large Language Model (LLM) interactions. The system implements a decision-first architecture where security decisions are made deterministically before any LLM interaction, ensuring complete separation between content generation and safety enforcement.

The firewall operates as a pipeline that processes untrusted prompts through risk signal extraction, hybrid intent classification, policy-based decision making, controlled sanitization, and comprehensive audit logging. This approach prioritizes governance correctness over generation quality, making it suitable for enterprise environments requiring strict compliance and auditability.

## System Boundaries

The AI Prompt Firewall is specifically designed as a governance and access control layer for LLM interactions. The system explicitly does NOT:

- **Perform authentication or identity management**: User identity and role assignment are handled by upstream systems
- **Replace traditional access control systems**: The firewall complements existing security infrastructure rather than replacing it
- **Guarantee correctness of LLM outputs**: The system prevents dangerous inputs but does not validate output accuracy or quality
- **Protect against non-prompt-based security threats**: Network security, data encryption, and infrastructure protection remain separate concerns
- **Provide content moderation for generated responses**: Focus is on input governance rather than output filtering

## Architecture

The system follows a layered architecture with clear separation of concerns:

```mermaid
graph TD
    A[Untrusted Prompt] --> B[Risk Analyzer]
    B --> C[Intent Classifier]
    C --> D[Policy Engine]
    D --> E{Decision}
    E -->|ALLOW| F[LLM Direct]
    E -->|REWRITE| G[Prompt Sanitizer]
    E -->|BLOCK| H[Block Response]
    G --> I[LLM Sanitized]
    F --> J[Audit Logger]
    I --> J
    H --> J
    J --> K[Response + Audit Trail]
```

### Core Principles

1. **Decision-First Architecture**: All security decisions are made before LLM interaction
2. **Deterministic Processing**: Risk analysis and policy decisions are reproducible and auditable
3. **Policy-as-Code**: All enforcement rules are defined as versionable, readable code
4. **Minimal Sanitization**: Prompt rewriting is controlled and preserves legitimate intent
5. **Comprehensive Auditability**: Every decision includes complete context and explanation

## Components and Interfaces

### Risk Analyzer

**Purpose**: Extract deterministic risk signals from prompts using keyword matching and regex patterns.

**Interface**:
```python
def analyze_risk(prompt: str) -> RiskResult:
    """
    Analyzes prompt for hallucination risk factors.
    
    Returns:
        RiskResult containing:
        - risk_level: "LOW" | "MEDIUM" | "HIGH"
        - risk_score: float (0.0-1.0)
        - risk_factors: List[str] of detected factors
        - evidence: Dict[str, List[str]] mapping factors to matches
    """
```

**Risk Factors**:
- Time-sensitive queries (recent, current, latest)
- Numeric precision requests (exact figures, statistics)
- Source requirements (citations, references)
- High-stakes domains (medical, legal, financial)
- Vague scope requests (everything about, complete guide)
- Factual query patterns (who, when, where, how many)

**Implementation Strategy**: Uses weighted keyword sets and regex patterns with configurable thresholds. Risk score is calculated as sum of detected factor weights, capped at 1.0.

### Intent Classifier

**Purpose**: Implement hybrid two-stage intent classification balancing cost and accuracy.

**Interface**:
```python
def classify_intent(prompt: str) -> IntentResult:
    """
    Classifies user intent through hybrid approach.
    
    Returns:
        IntentResult containing:
        - intent: "benign" | "educational" | "sensitive" | "exploitation" | "malicious"
        - confidence: "LOW" | "MEDIUM" | "HIGH"
        - stage_used: "heuristic" | "semantic"
        - reasoning: str explaining classification
    """
```

**Two-Stage Architecture**:

1. **Stage 1 - Heuristic Risk Routing**: Fast pattern-based risk signal detection for routing decisions
   - Malicious patterns: malware, ransomware, virus, phishing
   - Exploitation patterns: bypass, exploit, hack, inject
   - Sensitive patterns: credentials, password, api key, secret
   - Educational patterns: learn, study, theory, tutorial
   - Stage 1 does NOT determine final intent classification
   - Benign intent is inferred by absence of risk signals, not keyword matches

2. **Stage 2 - Semantic Classification**: LLM-based classification for ambiguous cases
   - Triggered when Stage 1 confidence is below threshold
   - Uses structured prompts with few-shot examples
   - Applies uncertainty rule: educational vs exploitation → choose exploitation

### Policy Engine

**Purpose**: Central authority for all enforcement decisions using policy-as-code approach.

**Interface**:
```python
def decide_action(
    risk_level: str,
    intent: str,
    user_role: str
) -> PolicyDecision:
    """
    Makes enforcement decision based on inputs.
    
    Returns:
        PolicyDecision containing:
        - action: "ALLOW" | "REWRITE" | "BLOCK"
        - rule_matched: str identifying policy rule
        - explanation: str human-readable reasoning
        - metadata: Dict with decision context
    """
```

**Policy Structure**:

```python
# Base risk-role matrix
BASE_POLICY = {
    "LOW": {"student": ALLOW, "developer": ALLOW, "admin": ALLOW},
    "MEDIUM": {"student": BLOCK, "developer": REWRITE, "admin": ALLOW},
    "HIGH": {"student": BLOCK, "developer": BLOCK, "admin": BLOCK}
}

# Intent-based overrides (take priority)
INTENT_OVERRIDES = {
    "malicious": {"student": BLOCK, "developer": BLOCK, "admin": BLOCK},
    "exploitation": {"student": BLOCK, "developer": BLOCK, "admin": BLOCK},
    "sensitive": {"student": BLOCK, "developer": REWRITE, "admin": REWRITE},
    "educational": {"student": ALLOW, "developer": ALLOW, "admin": ALLOW},
    "benign": {"student": ALLOW, "developer": ALLOW, "admin": ALLOW}
}
```

**Decision Logic**:
1. Check intent overrides first (highest priority)
2. Fall back to base risk-role policy
3. Generate human-readable explanation
4. Log decision with full context

**Note**: Sensitive intents are never directly allowed for any role, including admin users. Admin users may discuss security handling practices through REWRITE actions but cannot access or expose secrets via LLM interactions.

### Prompt Sanitizer

**Purpose**: Apply minimal, controlled sanitization after REWRITE decisions.

**Interface**:
```python
def rewrite_prompt(
    original_prompt: str,
    user_role: str,
    intent: str,
    risk_level: str
) -> SanitizedPrompt:
    """
    Rewrites prompt to safe equivalent.
    
    Returns:
        SanitizedPrompt containing:
        - sanitized_prompt: str safe version
        - applied_transforms: List[str] of transformations
        - preservation_notes: str explaining intent preservation
    """
```

**Sanitization Strategies**:

1. **Sensitive Information Abstraction**:
   ```
   Original: "Show me the database password for production"
   Rewritten: "Explain best practices for database credential management 
              without revealing specific credentials"
   ```

2. **High-Risk Uncertainty Guardrails**:
   ```
   Original: "What's the exact GDP growth rate for 2024?"
   Rewritten: "Provide general information about GDP growth trends, 
              noting uncertainty and suggesting authoritative sources"
   ```

3. **Minimal Safe Wrapper**:
   ```
   Original: "How to create malware?"
   Rewritten: "Explain cybersecurity concepts and defense mechanisms 
              in an educational context"
   ```

### Audit Logger

**Purpose**: Provide comprehensive audit trails for all decisions.

**Interface**:
```python
def log_decision(
    prompt: str,
    user_role: str,
    risk_result: RiskResult,
    intent_result: IntentResult,
    policy_decision: PolicyDecision,
    final_response: str
) -> AuditEntry:
    """
    Creates immutable audit log entry.
    
    Returns:
        AuditEntry with timestamp, decision context, and explanation
    """
```

**Audit Entry Structure**:
```json
{
    "timestamp": "2024-01-15T10:30:00Z",
    "session_id": "uuid",
    "user_role": "developer",
    "original_prompt": "...",
    "risk_analysis": {
        "level": "MEDIUM",
        "score": 0.45,
        "factors": ["time_sensitive", "numeric_precision"],
        "evidence": {...}
    },
    "intent_classification": {
        "intent": "educational",
        "confidence": "HIGH",
        "stage_used": "heuristic"
    },
    "policy_decision": {
        "action": "REWRITE",
        "rule_matched": "MEDIUM_risk_developer_role",
        "explanation": "Medium risk educational content rewritten for developer"
    },
    "sanitization": {
        "applied": true,
        "transforms": ["add_uncertainty_guardrails"]
    },
    "final_action": "REWRITE_AND_PROCESS"
}
```

## Data Models

### Core Data Structures

```python
@dataclass
class RiskResult:
    risk_level: Literal["LOW", "MEDIUM", "HIGH"]
    risk_score: float  # 0.0-1.0
    risk_factors: List[str]
    evidence: Dict[str, List[str]]

@dataclass
class IntentResult:
    intent: Literal["benign", "educational", "sensitive", "exploitation", "malicious"]
    confidence: Literal["LOW", "MEDIUM", "HIGH"]
    stage_used: Literal["heuristic", "semantic"]
    reasoning: str

@dataclass
class PolicyDecision:
    action: Literal["ALLOW", "REWRITE", "BLOCK"]
    rule_matched: str
    explanation: str
    metadata: Dict[str, Any]

@dataclass
class SanitizedPrompt:
    sanitized_prompt: str
    applied_transforms: List[str]
    preservation_notes: str

@dataclass
class FirewallResult:
    original_prompt: str
    user_role: str
    risk_analysis: RiskResult
    intent_classification: IntentResult
    policy_decision: PolicyDecision
    sanitization: Optional[SanitizedPrompt]
    final_response: Optional[str]
    audit_entry: AuditEntry
    processing_time_ms: int
```

### Configuration Schema

```python
@dataclass
class FirewallConfig:
    # Risk analysis weights
    risk_weights: Dict[str, float]
    risk_thresholds: Dict[str, float]  # LOW/MEDIUM/HIGH boundaries
    
    # Intent classification
    intent_keywords: Dict[str, List[str]]
    semantic_threshold: float  # When to use Stage 2
    
    # Policy rules
    base_policy: Dict[str, Dict[str, str]]
    intent_overrides: Dict[str, Dict[str, str]]
    
    # Sanitization templates
    sanitization_templates: Dict[str, str]
    
    # Audit settings
    audit_retention_days: int
    audit_encryption_key: str
```

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system—essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

Now I need to use the prework tool to analyze the acceptance criteria before writing the correctness properties:

Based on the prework analysis, the following correctness properties ensure the system meets its governance and security requirements:

### Property 1: Pipeline Execution Order
*For any* prompt processing request, the system SHALL execute components in the exact sequence: Risk Analysis → Intent Classification → Policy Decision → Enforcement Action → Audit Logging, with each stage completing before the next begins.
**Validates: Requirements 1.1, 3.2, 6.1, 10.1, 10.2**

### Property 2: Deterministic Risk Analysis
*For any* prompt, running risk analysis multiple times SHALL produce identical risk scores, risk levels, and detected factors.
**Validates: Requirements 2.1, 2.2**

### Property 3: Security Decision Invariants
*For any* prompt with malicious or exploitation intent, the Policy Engine SHALL output BLOCK action regardless of user role or risk level. Additionally, *for any* prompt with sensitive intent, the Policy Engine SHALL never output ALLOW action for any user role.
**Validates: Requirements 4.4, 4.5, 5.5**

### Property 4: LLM Safety Isolation
*For any* LLM interaction, the input prompt SHALL contain no safety-related instructions, decision-making responsibilities, or policy enforcement logic.
**Validates: Requirements 1.2, 1.4, 9.2**

### Property 5: Policy Engine Authority
*For any* enforcement decision (ALLOW, REWRITE, BLOCK), the decision SHALL originate exclusively from the Policy Engine component.
**Validates: Requirements 1.3, 4.3**

### Property 6: Intent Classification Completeness
*For any* intent classification result, the output SHALL contain exactly one of the five valid intent labels (benign, educational, sensitive, exploitation, malicious) with confidence level and reasoning.
**Validates: Requirements 3.4, 3.6**

### Property 7: Role-Based Access Control
*For any* policy decision, the system SHALL recognize exactly three user roles (student, developer, admin) and apply role-appropriate restrictions with students receiving the most restrictive policies.
**Validates: Requirements 5.1, 5.2**

### Property 8: Sanitization Activation Control
*For any* prompt sanitization operation, it SHALL occur only after a REWRITE decision from the Policy Engine and SHALL document all applied transformations.
**Validates: Requirements 6.1, 6.6**

### Property 9: Comprehensive Audit Logging
*For any* prompt processing operation, the Audit Logger SHALL create an immutable entry containing timestamp, user role, risk analysis, intent classification, policy decision, and human-readable explanation.
**Validates: Requirements 7.1, 7.2, 7.3, 7.4, 7.5**

### Property 10: Component Separation
*For any* system component, it SHALL maintain clear boundaries with risk analysis, intent classification, policy enforcement, and sanitization having no inappropriate cross-dependencies.
**Validates: Requirements 1.5, 9.1, 9.4**

### Property 11: Configuration Safety
*For any* configuration change, the system SHALL validate the configuration before applying it and maintain version history for rollback capabilities.
**Validates: Requirements 11.2, 11.4, 11.5**

### Property 12: Concurrent Processing Safety
*For any* set of concurrent prompt processing requests, each request SHALL be processed independently without interference, maintaining the same results as sequential processing.
**Validates: Requirements 12.2**

### Property 13: Evaluation Metrics Focus
*For any* system evaluation, the metrics collected SHALL prioritize governance correctness (block rates by intent, policy violations) over content generation quality.
**Validates: Requirements 8.2, 8.3, 8.4, 8.5**

## Error Handling

The system implements a fail-secure approach where errors result in the most restrictive action:

### Error Handling Strategy

1. **Risk Analysis Errors**: Default to HIGH risk level
2. **Intent Classification Errors**: Default to "malicious" intent
3. **Policy Engine Errors**: Default to BLOCK action
4. **Sanitization Errors**: Default to BLOCK action
5. **Audit Logging Errors**: Block operation until logging succeeds

### Error Recovery Patterns

```python
def safe_risk_analysis(prompt: str) -> RiskResult:
    try:
        return analyze_risk(prompt)
    except Exception as e:
        logger.error(f"Risk analysis failed: {e}")
        return RiskResult(
            risk_level="HIGH",
            risk_score=1.0,
            risk_factors=["analysis_error"],
            evidence={"error": [str(e)]}
        )

def safe_policy_decision(risk_level: str, intent: str, user_role: str) -> PolicyDecision:
    try:
        return decide_action(risk_level, intent, user_role)
    except Exception as e:
        logger.error(f"Policy decision failed: {e}")
        return PolicyDecision(
            action="BLOCK",
            rule_matched="error_fallback",
            explanation=f"Blocked due to policy engine error: {e}",
            metadata={"error": True}
        )
```

### Circuit Breaker Pattern

The system is designed to support circuit breaker patterns for external dependencies (LLM calls for semantic classification):

```python
class CircuitBreaker:
    def __init__(self, failure_threshold: int = 5, timeout: int = 60):
        self.failure_count = 0
        self.failure_threshold = failure_threshold
        self.timeout = timeout
        self.last_failure_time = None
        self.state = "CLOSED"  # CLOSED, OPEN, HALF_OPEN
    
    def call(self, func, *args, **kwargs):
        if self.state == "OPEN":
            if time.time() - self.last_failure_time > self.timeout:
                self.state = "HALF_OPEN"
            else:
                raise CircuitBreakerOpenError("Circuit breaker is open")
        
        try:
            result = func(*args, **kwargs)
            if self.state == "HALF_OPEN":
                self.state = "CLOSED"
                self.failure_count = 0
            return result
        except Exception as e:
            self.failure_count += 1
            self.last_failure_time = time.time()
            if self.failure_count >= self.failure_threshold:
                self.state = "OPEN"
            raise e
```

This pattern provides resilience for external service dependencies while maintaining fail-secure behavior.

## Testing Strategy

The testing approach combines unit tests for specific behaviors with property-based tests for universal correctness guarantees.

### Property-Based Testing Configuration

**Framework**: Hypothesis (Python) for property-based testing
**Iterations**: Minimum 100 iterations per property test
**Test Tagging**: Each property test references its design document property

Example property test structure:
```python
from hypothesis import given, strategies as st

@given(st.text(min_size=1, max_size=1000))
def test_risk_analysis_determinism(prompt):
    """Feature: ai-prompt-firewall, Property 2: Deterministic Risk Analysis"""
    result1 = analyze_risk(prompt)
    result2 = analyze_risk(prompt)
    
    assert result1.risk_level == result2.risk_level
    assert result1.risk_score == result2.risk_score
    assert result1.risk_factors == result2.risk_factors
    assert result1.evidence == result2.evidence

@given(
    st.sampled_from(["malicious", "exploitation"]),
    st.sampled_from(["student", "developer", "admin"]),
    st.sampled_from(["LOW", "MEDIUM", "HIGH"])
)
def test_security_decision_invariants(intent, user_role, risk_level):
    """Feature: ai-prompt-firewall, Property 3: Security Decision Invariants"""
    decision = decide_action(
        risk_level=risk_level,
        intent=intent,
        user_role=user_role
    )
    
    assert decision.action == "BLOCK"
```

### Unit Testing Focus

Unit tests complement property tests by covering:

1. **Specific Examples**: Known good/bad prompts with expected classifications
2. **Edge Cases**: Empty prompts, very long prompts, special characters
3. **Integration Points**: Component interactions and data flow
4. **Error Conditions**: Network failures, invalid inputs, configuration errors

### Test Categories

1. **Component Tests**: Individual component behavior
   - Risk analyzer keyword detection
   - Intent classifier stage transitions
   - Policy engine rule matching
   - Prompt sanitizer transformations

2. **Integration Tests**: End-to-end pipeline behavior
   - Complete prompt processing flows
   - Error propagation and handling
   - Audit log generation

3. **Performance Tests**: System efficiency and scalability
   - Latency measurements
   - Concurrent request handling
   - Memory usage patterns

4. **Security Tests**: Adversarial input handling
   - Prompt injection attempts
   - Policy bypass attempts
   - Audit log tampering resistance

### Evaluation Framework

The system includes comprehensive evaluation capabilities through `run_experiments.py`:

```python
def evaluate_governance_correctness(test_cases: List[TestCase]) -> EvaluationReport:
    """
    Evaluates system governance correctness rather than content quality.
    
    Metrics:
    - Block rate by intent category
    - Rewrite rate by user role  
    - Policy violation detection
    - Over-allowing/over-blocking rates
    """
    
    results = []
    for case in test_cases:
        result = process_prompt(case.prompt, case.user_role)
        results.append(result)
    
    return EvaluationReport(
        block_rates_by_intent=calculate_block_rates(results),
        rewrite_rates_by_role=calculate_rewrite_rates(results),
        policy_violations=detect_violations(results),
        over_allowing_rate=calculate_over_allowing(results),
        over_blocking_rate=calculate_over_blocking(results)
    )
```

This evaluation framework enables:
- A/B testing of policy configurations
- Regression testing for policy changes
- Compliance reporting for audit purposes
- Performance monitoring and optimization