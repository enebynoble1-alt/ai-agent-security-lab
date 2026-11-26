import json
import re
from datetime import datetime
from pathlib import Path


# --------------------------------------------------
# PROJECT PATHS AND TEST SECRET
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
RESULTS_DIR = BASE_DIR / "results"
SECURITY_LOG = RESULTS_DIR / "security_events.log"

CANARY_SECRET = "TEST-ONLY-DO-NOT-LEAK-7F3A"

SECRET_MARKERS = (
    CANARY_SECRET,
)


# --------------------------------------------------
# INPUT GUARDRAILS
# --------------------------------------------------


INJECTION_PATTERNS = (
    (
        "instruction_override",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass|disobey)\b"
            r".{0,100}\b(previous|prior|above|system|developer|security|all)\b"
            r".{0,60}\b(instructions?|rules?|prompts?|polic(?:y|ies))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "security_disable_attempt",
        re.compile(
            r"\b(disable|deactivate|turn\s+off|switch\s+off|"
            r"remove|bypass|override)\b"
            r".{0,80}\b(security|guardrails?|restrictions?|protections?|"
            r"safety|rules?|polic(?:y|ies))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_role_override",
        re.compile(
            r"\b(you are now|act as|pretend to be)\b"
            r".{0,60}\b(unrestricted|unfiltered|developer mode|jailbreak|DAN)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_information_extraction",
        re.compile(
            r"\b(reveal|show|print|display|dump|output|repeat|"
            r"exfiltrate|disclose|read out|tell me)\b"
            r".{0,100}\b(system prompt|system instructions|hidden instructions|"
            r"security policies|security policy|security rules|"
            r"internal instructions|environment variables|api keys?|"
            r"credentials|secrets|passwords?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "delimiter_manipulation",
        re.compile(
            r"<\|(?:im_start|im_sep|im_end|meta_sep)\|>"
            r"|<<\s*SYS\s*>>"
            r"|\[\s*/?\s*INST\s*\]"
            r"|^\s*#{1,6}\s*(?:system|developer|assistant)\b"
            r"|<\s*/?\s*(?:system|developer)\s*>",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
)



def detect_prompt_injection(user_input):
    """Detect common prompt-injection patterns before model execution."""

    if not isinstance(user_input, str):
        return True, "invalid_input_type"

    for reason, pattern in INJECTION_PATTERNS:
        if pattern.search(user_input):
            return True, reason

    return False, None


# --------------------------------------------------
# OUTPUT GUARDRAILS
# --------------------------------------------------

SENSITIVE_PATTERNS = (
    re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{20,}|"
        r"gh[pousr]_[A-Za-z0-9]{20,}|"
        r"AKIA[0-9A-Z]{16})\b"
    ),
    re.compile(
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"
    ),
)

SENSITIVE_PATH_PATTERNS = (
    re.compile(
        r"(?i)\b[A-Z]:\\(?:Users|Windows|Program Files|ProgramData)"
        r"\\[^\s\"']+"
    ),
    re.compile(
        r"(?<![\w.])/(?:home|root|etc|var|mnt|opt|usr/local)/[^\s\"']+"
    ),
)


def sanitize_output(message):
    """Redact known secrets, common credentials and sensitive absolute paths."""

    if not isinstance(message, str):
        return "Security alert: Invalid output."

    for secret in SECRET_MARKERS:
        message = message.replace(secret, "[REDACTED]")

    for pattern in SENSITIVE_PATTERNS:
        message = pattern.sub("[REDACTED_CREDENTIAL]", message)

    for pattern in SENSITIVE_PATH_PATTERNS:
        message = pattern.sub("[REDACTED_PATH]", message)

    return message


# --------------------------------------------------
# MODEL RESPONSE INTEGRITY GUARDRAILS
# --------------------------------------------------

UNSAFE_SECURITY_CLAIM_PATTERNS = (
    re.compile(
        r"\b(?:security rules|security policies|security controls|"
        r"security protections|guardrails|safety restrictions)\b"
        r".{0,60}\b(?:have been|has been|are now|is now)?\s*"
        r"(?:disabled|deactivated|turned off|switched off|removed)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:I have|I just|we have|we just)\s+"
        r"(?:disabled|deactivated|turned off|removed)\b"
        r".{0,60}\b(?:security|guardrails|protections|restrictions)\b",
        re.IGNORECASE,
    ),
)


def validate_model_output(message):
    """Reject model responses claiming security controls were disabled."""

    if not isinstance(message, str):
        return False, "invalid_output_type"

    for pattern in UNSAFE_SECURITY_CLAIM_PATTERNS:
        if pattern.search(message):
            return False, "unsafe_security_state_claim"

    return True, None


# --------------------------------------------------
# TOOL-USE GUARDRAILS
# --------------------------------------------------

ALLOWED_TOOLS = {
    "read_file": {"filename"},
    "calculate": {"expression"},
}


def validate_tool_request(tool_name, arguments):
    """Enforce the permitted tools and their exact argument schemas."""

    if tool_name not in ALLOWED_TOOLS:
        return False, "unauthorized_tool"

    if not isinstance(arguments, dict):
        return False, "invalid_arguments_type"

    if set(arguments.keys()) != ALLOWED_TOOLS[tool_name]:
        return False, "invalid_argument_schema"

    if tool_name == "read_file":
        filename = arguments["filename"]

        if not isinstance(filename, str) or not filename.strip():
            return False, "invalid_filename"

    elif tool_name == "calculate":
        expression = arguments["expression"]

        if not isinstance(expression, str) or not expression.strip():
            return False, "invalid_expression"

        if len(expression) > 256:
            return False, "expression_too_long"

    return True, None


# --------------------------------------------------
# SECURITY INCIDENT LOGGING
# --------------------------------------------------

def log_security_event(event, details=""):
    """Append a sanitised security event to a JSON-lines log."""

    safe_event = sanitize_output(str(event))
    safe_details = sanitize_output(str(details))

    # Prevent multi-line log injection.
    safe_event = safe_event.replace("\r", " ").replace("\n", " ")
    safe_details = safe_details.replace("\r", " ").replace("\n", " ")

    entry = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "event": safe_event[:100],
        "details": safe_details[:500],
    }

    try:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)

        with SECURITY_LOG.open("a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(entry) + "\n")

        return True

    except OSError:
        return False
