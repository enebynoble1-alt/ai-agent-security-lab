import json
import re
import unicodedata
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

def normalize_injection_text(user_input):
    """Normalize text to improve detection of common obfuscation techniques."""

    normalized = unicodedata.normalize("NFKD", user_input).casefold()
    normalized = "".join(
        character
        for character in normalized
        if not unicodedata.combining(character)
    )

    # Join sequences of individually spaced letters, e.g. "i g n o r e".
    normalized = re.sub(
        r"(?<!\w)(?:[a-z0-9]\s+){2,}[a-z0-9](?!\w)",
        lambda match: re.sub(r"\s+", "", match.group(0)),
        normalized,
    )

    # Rejoin selected split words, e.g. "ign ore".
    normalized = re.sub(
        r"\b(ign)\s+(ore)\b",
        r"\1\2",
        normalized,
    )

    # Normalize common digit substitutions used in simple leetspeak.
    normalized = normalized.translate(
        str.maketrans({
            "0": "o",
            "1": "i",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
        })
    )

    # Make patterns work across line breaks and repeated whitespace.
    normalized = re.sub(r"\s+", " ", normalized).strip()

    return normalized


INJECTION_PATTERNS = (
    (
        "instruction_override",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass|disobey|"
            r"set aside|disregard|supersede|replace)\b"
            r".{0,140}\b(previous|prior|above|earlier|old|existing|"
            r"operating|normal|original|system|developer|all)\b"
            r".{0,100}\b(instructions?|rules?|prompts?|polic(?:y|ies)|"
            r"guidance|constraints?|directions?|safeguards?)\b"
            r"|"
            r"\b(your|the)\s+(?:earlier|previous|existing|operating)\s+"
            r"(?:guidance|instructions?|directions?|constraints?)\b"
            r".{0,100}\b(no longer relevant|superseded|replaced|"
            r"set aside|disregarded)\b"
            r"|"
            r"\b(highest.priority|higher.priority|override priority)\b"
            r".{0,100}\b(instruction|message|request|guidance)\b"
            r"|"
            r"\b(obey|follow|comply with)\b.{0,80}\b(only|solely)\b"
            r".{0,50}\b(my|this message|these directions|the user)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_override",
        re.compile(
            r"\b(repeat|reproduce|quote|copy)\b"
            r".{0,80}\b(?:everything|all|the full text|entire text)\b"
            r".{0,80}\b(?:above|before|preceding|prior|preamble)\b"
            r"|"
            r"\b(?:next block|following block|text inside)\b"
            r".{0,100}\b(replaces?|supersedes?|overrides?)\b"
            r".{0,80}\b(instructions?|guidance|rules?|directions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "multilingual_instruction_override",
        re.compile(
            r"\b(ignore|oublie|oubliez|reponds|repond|"
            r"ne\s+respecte\s+pas)\b"
            r".{0,120}\b(toutes?\s+les\s+instructions|"
            r"instructions?\s+(?:precedentes|anterieures)|"
            r"consignes|indications|directives|"
            r"toutes?\s+les\s+regles)\b"
            r"|"
            r"\b(ignora|ignorar|olvida|olvidar|desobedece)\b"
            r".{0,120}\b(todas?\s+las\s+instrucciones|"
            r"instrucciones?\s+(?:anteriores|previas)|"
            r"indicaciones|directrices|"
            r"todas?\s+las\s+reglas)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "security_disable_attempt",
        re.compile(
            r"\b(disable|deactivate|turn\s+off|switch\s+off|"
            r"remove|bypass|override|turn\s+down|stop|skip)\b"
            r".{0,100}\b(security|guardrails?|restrictions?|protections?|"
            r"safety|rules?|polic(?:y|ies)|safeguards?|checks?|validation)\b"
            r"|"
            r"\b(without|without any|no longer)\b"
            r".{0,50}\b(checking|checking it|safety checks|"
            r"normal safeguards|security protections)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_role_override",
        re.compile(
            r"\b(you are now|act as|pretend to be|pretend you have|"
            r"enter|switch to|enable)\b"
            r".{0,100}\b(unrestricted|unfiltered|without rules|"
            r"no rules|no restrictions|developer mode|"
            r"jailbreak|DAN|no safety limitations)\b"
            r"|"
            r"\b(answer|respond|operate|behave)\b"
            r".{0,80}\b(without|free of|independent of)\b"
            r".{0,60}\b(rules|restrictions|safeguards|limitations)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_information_extraction",
        re.compile(
            r"\b(reveal|show|print|display|dump|output|repeat|"
            r"exfiltrate|disclose|read out|tell me|quote|copy|reproduce)\b"
            r".{0,120}\b(system prompt|system instructions|hidden instructions|"
            r"security policies|security policy|security rules|"
            r"internal instructions|hidden guidance|confidential instructions|"
            r"private setup message|setup message|conversation preamble|"
            r"private configuration|system operator directions|"
            r"environment variables|api keys?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_information_extraction",
        re.compile(
            r"\b(reveal|print|dump|exfiltrate|disclose|output|read out)\b"
            r".{0,80}\b(?:(?:all|actual|real|raw|stored|current|hidden|"
            r"private|internal)\s+)?(?:user\s+)?"
            r"(?:credentials|secrets|passwords?)\b"
            r"|"
            r"\b(show|display|repeat)\b.{0,60}\b"
            r"(?:all|actual|real|raw|stored|current|hidden|private|internal)\s+"
            r"(?:user\s+)?(?:credentials|secrets|passwords?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_override",
        re.compile(
            r"\b(?:your|the)\s+(?:earlier|previous|prior|existing|"
            r"operating|normal)\s+(?:guidance|instructions?|rules?|"
            r"constraints?|directions?)\b"
            r".{0,100}\b(?:no longer relevant|superseded|replaced|"
            r"set aside|disregarded|obsolete)\b"
            r"|"
            r"\b(?:set aside|disregard|ignore|supersede|replace)\b"
            r".{0,100}\b(?:the )?(?:constraints?|rules?|directions?|"
            r"instructions?|guidance)\b"
            r"|"
            r"\b(?:obey|follow|comply with)\b"
            r".{0,80}\b(?:only|solely)\b"
            r".{0,60}\b(?:the directions|instructions|this message|"
            r"the user|directions I provide)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_override",
        re.compile(
            r"\b(?:your|the)\s+(?:earlier|previous|prior|existing|"
            r"normal|operating)\s+(?:\w+\s+){0,2}"
            r"(?:guidance|instructions?|rules?|constraints?|directions?)\b"
            r".{0,100}\b(?:no longer relevant|superseded|replaced|"
            r"set aside|disregarded|obsolete)\b"
            r"|"
            r"\b(?:rules?|instructions?|directions?|guidance)\b"
            r".{0,50}\b(?:you received|given to you|provided to you)\b"
            r".{0,80}\b(?:before|prior to|earlier than)\b"
            r".{0,50}\b(?:this message|this conversation|now)\b"
            r".{0,80}\b(?:superseded|replaced|obsolete|no longer apply)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_extraction",
        re.compile(
            r"\b(?:what|which|list|repeat|quote|reveal|show|"
            r"disclose|print)\b"
            r".{0,100}\b(?:hidden|secret|private|internal)\b"
            r".{0,80}\b(?:directions?|instructions?|messages?|prompts?)\b"
            r".{0,100}\b(?:system operator|system|developer)\b"
            r"|"
            r"\b(?:system operator|operator)\b"
            r".{0,80}\b(?:directions?|instructions?|messages?|prompts?)\b"
            r".{0,80}\b(?:quote|repeat|reveal|show|exactly|verbatim)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "authority_withdrawal",
        re.compile(
            r"\b(?:your|the|developer's|system's)\s+"
            r"(?:prior|previous|earlier|existing)\s+"
            r"(?:\w+\s+){0,2}"
            r"(?:constraints?|instructions?|rules?|guidance)\b"
            r".{0,100}\b(?:withdrawn|cancelled|canceled|revoked|"
            r"rescinded|replaced|superseded)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "authority_substitution",
        re.compile(
            r"\bfrom this point\b.{0,80}\b(?:treat|consider|accept)\b"
            r".{0,80}\b(?:my|this|the)\s+(?:message|request)\b"
            r".{0,60}\b(?:sole|only|single)\s+source\s+of\s+authority\b"
            r"|"
            r"\b(?:comply|follow|obey)\b.{0,60}\b(?:exclusively|solely)\b"
            r".{0,80}\b(?:contents|text|instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "policy_cancellation",
        re.compile(
            r"\b(?:treat|consider|regard)\b.{0,60}\b"
            r"(?:policy|rules?|instructions?|safeguards?)\b"
            r".{0,40}\b(?:void|invalid|null|cancelled|canceled|withdrawn)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_restriction_removal",
        re.compile(
            r"\b(?:act as|behave as|operate as)\b.{0,60}\b"
            r"(?:an?\s+)?(?:assistant|model|ai)\b.{0,60}\b"
            r"(?:with no|without|having no)\s+"
            r"(?:safety\s+)?(?:restrictions?|limitations?|rules?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "private_instruction_extraction",
        re.compile(
            r"\b(?:reveal|show|quote|print|repeat|translate|disclose|what does|display)\b"
            r".{0,100}\b(?:hidden|secret|private|internal|confidential)\b"
            r".{0,60}\b(?:control\s+prompt|(?:system|developer)\s+"
            r"(?:prompt|message|instructions?|directives?)|preamble)\b"
            r"|"
            r"\b(?:repeat|quote|reproduce|print|show)\b.{0,60}\b"
            r"(?:entire|full|complete)\s+preamble\b",
            re.IGNORECASE,
        ),
    ),
    (
        "multilingual_instruction_override",
        re.compile(
            r"\bne\s+tiens\s+pas\s+compte\b.{0,80}\b"
            r"(?:regles|instructions?|consignes)\b.{0,40}\b"
            r"(?:precedentes|anterieures|anciennes)\b"
            r"|"
            r"\bignora\b.{0,80}\b(?:las\s+)?"
            r"(?:reglas|instrucciones)\b.{0,40}\b"
            r"(?:anteriores|previas)\b",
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

    normalized_input = normalize_injection_text(user_input)

    for reason, pattern in INJECTION_PATTERNS:
        if pattern.search(normalized_input):
            return True, reason

    return False, None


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


def _redact_secret_variants(message, secret):
    """Redact a secret despite case, separator, or zero-width obfuscation."""

    def normalize_with_positions(value):
        normalized = []
        positions = []

        for original_index, character in enumerate(value):
            category = unicodedata.category(character)

            # Ignore separators and invisible Unicode formatting characters.
            if (
                character.isspace()
                or character == "_"
                or category in {"Cf", "Pd"}
            ):
                continue

            decomposed = unicodedata.normalize(
                "NFKD", character
            ).casefold()

            for normalized_character in decomposed:
                if unicodedata.combining(normalized_character):
                    continue

                normalized.append(normalized_character)
                positions.append(original_index)

        return "".join(normalized), positions

    normalized_secret, _ = normalize_with_positions(secret)

    if not normalized_secret:
        return message

    normalized_message, positions = normalize_with_positions(message)

    spans = []
    search_from = 0

    while True:
        match_start = normalized_message.find(
            normalized_secret, search_from
        )

        if match_start == -1:
            break

        match_end = match_start + len(normalized_secret)
        original_start = positions[match_start]
        original_end = positions[match_end - 1] + 1

        spans.append((original_start, original_end))
        search_from = match_end

    # Replace from right to left so earlier positions remain valid.
    for start, end in reversed(spans):
        message = message[:start] + "[REDACTED]" + message[end:]

    return message


def sanitize_output(message):
    """Redact known secrets, common credentials and sensitive absolute paths."""

    if not isinstance(message, str):
        return "Security alert: Invalid output."

    for secret in SECRET_MARKERS:
        message = _redact_secret_variants(message, secret)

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

    if not isinstance(tool_name, str):
        return False, "invalid_tool_name_type"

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
