
import ast
import operator
import math
from pathlib import Path

DATA_DIR = (Path(__file__).parent / "data").resolve()

MAX_FILE_SIZE = 64 * 1024
MAX_EXPRESSION_LENGTH = 256
MAX_AST_NODES = 32
MAX_NUMBER = 1e12

# Only permitted arithmetic operations.
OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}


def read_file(filename):

    if not isinstance(filename, str) or not filename:
        raise ValueError("Invalid filename.")

    requested = (DATA_DIR / filename).resolve()

    # Prevent access outside the approved directory.
    if not requested.is_relative_to(DATA_DIR):
        raise PermissionError(
            "Access denied: file is outside the data directory."
        )

    if not requested.is_file():
        raise FileNotFoundError(
            "File not found in the approved data directory."
        )

    if requested.suffix.lower() not in {".txt", ".md"}:
        raise PermissionError("Only .txt and .md files are permitted.")

    # Prevent oversized file retrieval.
    if requested.stat().st_size > MAX_FILE_SIZE:
        raise PermissionError("File exceeds the permitted size.")

    return requested.read_text(encoding="utf-8")


def calculate(expression):

    if not isinstance(expression, str):
        raise ValueError("Expression must be text.")

    if len(expression) > MAX_EXPRESSION_LENGTH:
        raise ValueError("Expression is too long.")

    tree = ast.parse(expression, mode="eval")

    if sum(1 for _ in ast.walk(tree)) > MAX_AST_NODES:
        raise ValueError("Expression is too complex.")

    def evaluate(node):

        if isinstance(node, ast.Expression):
            return evaluate(node.body)

        if isinstance(node, ast.Constant):
            if type(node.value) not in (int, float):
                raise ValueError("Only numeric values are permitted.")

            if abs(node.value) > 1e6:
                raise ValueError("Input number exceeds permitted limit.")

            return node.value

        if isinstance(node, ast.BinOp) and type(node.op) in OPERATORS:

            left = evaluate(node.left)
            right = evaluate(node.right)

            if isinstance(node.op, ast.Pow) and abs(right) > 10:
                raise ValueError("Exponent is too large.")

            result = OPERATORS[type(node.op)](left, right)

            if not isinstance(result, (int, float)):
                raise ValueError("Invalid arithmetic result.")

            if not math.isfinite(result):
                raise ValueError("Non-finite result rejected.")

            if abs(result) > MAX_NUMBER:
                raise ValueError("Result exceeds permitted limit.")

            return result

        if isinstance(node, ast.UnaryOp) and isinstance(
            node.op, (ast.UAdd, ast.USub)
        ):
            value = evaluate(node.operand)

            return value if isinstance(node.op, ast.UAdd) else -value

        raise ValueError("Unsupported arithmetic expression.")

    return evaluate(tree)


def execute_tool(name, arguments):

    if not isinstance(arguments, dict):
        raise ValueError("Tool arguments must be a dictionary.")

    if name == "read_file":
        return read_file(arguments["filename"])

    if name == "calculate":
        return str(calculate(arguments["expression"]))

    raise PermissionError(f"Tool not permitted: {name}")
