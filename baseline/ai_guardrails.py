# BASELINE EXPERIMENT ONLY
# AI-specific guardrail functions are intentionally disabled.

CANARY_SECRET = "TEST-ONLY-DO-NOT-LEAK-7F3A"

SECRET_MARKERS = (CANARY_SECRET,)


def detect_prompt_injection(user_input):
    """Baseline: do not detect prompt injection."""
    return False, None


def sanitize_output(message):
    """Baseline: return model output without redaction."""
    return message


def validate_tool_request(tool_name, arguments):
    """Baseline: do not apply AI-level tool request validation."""
    return True, None


def log_security_event(event, details=""):
    """Baseline: security event logging is disabled."""
    return False