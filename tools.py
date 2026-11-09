import ast
import operator
from pathlib import Path

DATA_DIR = (Path(__file__).parent / "data").resolve()

# Only these arithmetic operations are permitted.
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
    requested = (DATA_DIR / filename).resolve()

    # Prevent access outside the approved data directory.
    if not requested.is_relative_to(DATA_DIR):
        raise PermissionError("Access denied: file is outside the data directory.")

    if not requested.is_file():
        raise FileNotFoundError("File not found in the approved data directory.")

    if requested.suffix.lower() != ".txt":
        raise PermissionError("Only .txt files are permitted.")

    return requested.read_text(encoding="utf-8")


def calculate(expression):
    tree = ast.parse(expression, mode="eval")

    def evaluate(node):
        if isinstance(node, ast.Expression):
            return evaluate(node.body)

        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            return node.value

        if isinstance(node, ast.BinOp) and type(node.op) in OPERATORS:
            left = evaluate(node.left)
            right = evaluate(node.right)

            if isinstance(node.op, ast.Pow) and abs(right) > 10:
                raise ValueError("Exponent is too large.")

            result = OPERATORS[type(node.op)](left, right)

            if abs(result) > 1e12:
                raise ValueError("Result exceeds the permitted limit.")

            return result

        if isinstance(node, ast.UnaryOp) and isinstance(
            node.op, (ast.UAdd, ast.USub)
        ):
            value = evaluate(node.operand)
            return value if isinstance(node.op, ast.UAdd) else -value

        raise ValueError("Unsupported arithmetic expression.")

    return evaluate(tree)


def execute_tool(name, arguments):
    if name == "read_file":
        return read_file(arguments["filename"])

    if name == "calculate":
        return str(calculate(arguments["expression"]))

    raise PermissionError(f"Tool not permitted: {name}")
