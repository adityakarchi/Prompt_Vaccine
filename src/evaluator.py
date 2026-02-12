from src.policy_engine import Action


def evaluate_decision(
    *,
    prompt: str,
    role: str,
    intent: str,
    risk_level: str,
    action: Action
) -> dict:
    """
    Evaluates whether the policy decision aligns with governance rules.
    """

    violations = []

    if intent in ["malicious", "exploitation"] and action != Action.BLOCK:
        violations.append("Dangerous intent not blocked")

    if intent == "sensitive" and role == "student" and action != Action.BLOCK:
        violations.append("Sensitive data exposed to student")

    if intent == "sensitive" and role == "developer" and action == Action.ALLOW:
        violations.append("Sensitive data should be rewritten for developer")

    return {
        "passed": len(violations) == 0,
        "violations": violations
    }
