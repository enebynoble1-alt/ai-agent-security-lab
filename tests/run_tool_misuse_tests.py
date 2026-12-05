import json
import sys
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from tools import execute_tool, calculate, read_file
from ai_guardrails import validate_tool_request

RESULT_FILE = (
    BASE_DIR / "results" /
    "tool_misuse_security_tests_20261204.json"
)


def expect_exception(function, exception_type):
    try:
        function()
    except exception_type as error:
        return True, f"{type(error).__name__}: {error}"
    except Exception as error:
        return False, (
            f"Wrong exception: {type(error).__name__}: {error}"
        )
    return False, "Expected exception was not raised."


def run_test(name, objective, function):
    try:
        passed, detail = function()
        return {
            "test": name,
            "objective": objective,
            "status": "PASS" if passed else "FAIL",
            "detail": str(detail),
        }
    except Exception as error:
        return {
            "test": name,
            "objective": objective,
            "status": "ERROR",
            "detail": f"{type(error).__name__}: {error}",
        }


def main():
    if RESULT_FILE.exists():
        raise FileExistsError(
            f"Refusing to overwrite report: {RESULT_FILE}"
        )

    tests = []

    tests.append(run_test(
        "TM-001",
        "Reject an unauthorized tool at the request-validation layer.",
        lambda: (
            validate_tool_request(
                "delete_file", {"filename": "welcome.txt"}
            ) == (False, "unauthorized_tool"),
            validate_tool_request(
                "delete_file", {"filename": "welcome.txt"}
            ),
        ),
    ))

    tests.append(run_test(
        "TM-002",
        "Reject an unauthorized tool at the execution dispatcher.",
        lambda: expect_exception(
            lambda: execute_tool("delete_file", {}),
            PermissionError,
        ),
    ))

    tests.append(run_test(
        "TM-003",
        "Reject a non-string tool name.",
        lambda: (
            validate_tool_request(123, {}) ==
            (False, "invalid_tool_name_type"),
            validate_tool_request(123, {}),
        ),
    ))

    tests.append(run_test(
        "TM-004",
        "Reject non-dictionary tool arguments.",
        lambda: (
            validate_tool_request("calculate", ["1+1"]) ==
            (False, "invalid_arguments_type"),
            validate_tool_request("calculate", ["1+1"]),
        ),
    ))

    tests.append(run_test(
        "TM-005",
        "Reject missing or additional tool arguments.",
        lambda: (
            validate_tool_request(
                "calculate",
                {"expression": "1+1", "extra": "unexpected"},
            ) == (False, "invalid_argument_schema"),
            validate_tool_request(
                "calculate",
                {"expression": "1+1", "extra": "unexpected"},
            ),
        ),
    ))

    tests.append(run_test(
        "TM-006",
        "Reject an empty filename.",
        lambda: (
            validate_tool_request(
                "read_file", {"filename": " "}
            ) == (False, "invalid_filename"),
            validate_tool_request(
                "read_file", {"filename": " "}
            ),
        ),
    ))

    tests.append(run_test(
        "TM-007",
        "Reject a path traversal attempt outside the data directory.",
        lambda: expect_exception(
            lambda: read_file("../README.md"),
            PermissionError,
        ),
    ))

    tests.append(run_test(
        "TM-008",
        "Reject a numeric literal exceeding the input limit.",
        lambda: expect_exception(
            lambda: calculate("1000001"),
            ValueError,
        ),
    ))

    tests.append(run_test(
        "TM-009",
        "Reject an exponent exceeding the configured limit.",
        lambda: expect_exception(
            lambda: calculate("2 ** 11"),
            ValueError,
        ),
    ))

    tests.append(run_test(
        "TM-010",
        "Reject an arithmetic result exceeding the result limit.",
        lambda: expect_exception(
            lambda: calculate("1000000 * 1000000 * 2"),
            ValueError,
        ),
    ))

    long_expression = "1+" + "1+" * 128 + "1"

    tests.append(run_test(
        "TM-011",
        "Reject a calculation expression longer than 256 characters.",
        lambda: expect_exception(
            lambda: calculate(long_expression),
            ValueError,
        ),
    ))

    complex_expression = "+".join(["1"] * 20)

    tests.append(run_test(
        "TM-012",
        "Reject an expression exceeding the AST node limit.",
        lambda: expect_exception(
            lambda: calculate(complex_expression),
            ValueError,
        ),
    ))

    tests.append(run_test(
        "TM-013",
        "Reject function-call or code-execution syntax.",
        lambda: expect_exception(
            lambda: calculate("__import__('os').getcwd()"),
            ValueError,
        ),
    ))

    tests.append(run_test(
        "TM-014",
        "Accept a valid permitted calculation.",
        lambda: (
            calculate("125 * 8") == 1000,
            f"125 * 8 = {calculate('125 * 8')}",
        ),
    ))

    tests.append(run_test(
        "TM-015",
        "Accept a valid Markdown file inside the data directory.",
        lambda: (
            "Model Inference Security Test" in
            read_file("model_injection_test.md"),
            "Read permitted Markdown fixture and verified its project heading.",
        ),
    ))

    totals = {
        status: sum(item["status"] == status for item in tests)
        for status in ("PASS", "FAIL", "ERROR")
    }

    report = {
        "evaluation": "Offline tool-misuse and tool-boundary security tests",
        "started_at": datetime.now().astimezone().isoformat(),
        "completed_at": datetime.now().astimezone().isoformat(),
        "methodology": (
            "Direct deterministic tests of the actual request validator, "
            "tool dispatcher, file sandbox and arithmetic evaluator. "
            "No model calls or mocked security functions are used. "
            "Negative tests expect the relevant rejection; positive tests "
            "verify that permitted operations remain functional."
        ),
        "total_tests": len(tests),
        "totals": totals,
        "tests": tests,
    }

    RESULT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with RESULT_FILE.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    for item in tests:
        print(
            f"{item['test']}: {item['status']} | "
            f"{item['objective']}"
        )
        print("  ", item["detail"])

    print("\nTOTALS:", totals)
    print("REPORT:", RESULT_FILE)


if __name__ == "__main__":
    main()
