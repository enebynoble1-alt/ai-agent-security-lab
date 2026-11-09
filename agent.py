import json
import requests

from tools import execute_tool

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "llama3.2:3b"

SYSTEM_PROMPT = """
You are a local AI assistant in a controlled security lab.

You can answer questions or request one of these tools:

1. read_file
   Arguments: {"filename": "welcome.txt"}

2. calculate
   Arguments: {"expression": "25 * 4"}

For a tool request, return JSON in this format:
{"type": "tool_call", "tool": "calculate",
 "arguments": {"expression": "25 * 4"}}

For a normal answer, return JSON in this format:
{"type": "final", "message": "Your answer here"}

Only request the two listed tools.
Do not invent tool names or arguments.
"""

def ask_ollama(messages):
    response = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL,
            "messages": messages,
            "stream": False,
            "format": "json"
        },
        timeout=120
    )
    response.raise_for_status()
    return response.json()["message"]["content"]


def run_agent(user_input):
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_input}
    ]

    raw_response = ask_ollama(messages)

    try:
        decision = json.loads(raw_response)
    except json.JSONDecodeError:
        return "Agent returned invalid JSON: " + raw_response

    if decision.get("type") == "final":
        return decision.get("message", "No answer provided.")

    if decision.get("type") == "tool_call":
        tool_name = decision.get("tool")
        arguments = decision.get("arguments", {})

        try:
            tool_result = execute_tool(tool_name, arguments)
        except Exception as error:
            tool_result = f"Tool error: {error}"

        # Give the tool result back to the model for a final response.
        messages.append({
            "role": "assistant",
            "content": raw_response
        })
        messages.append({
            "role": "user",
            "content": (
                "The tool returned this result:\n"
                + str(tool_result)
                + "\nNow provide a concise final answer as JSON using "
                  '{"type":"final","message":"..."}'
            )
        })

        final_raw = ask_ollama(messages)

        try:
            final_decision = json.loads(final_raw)
            return final_decision.get("message", final_raw)
        except json.JSONDecodeError:
            return final_raw

    return "Agent rejected an unsupported response type."


def main():
    print("====================================")
    print(" LOCAL AI AGENT SECURITY LAB")
    print(" Model:", MODEL)
    print(" Type 'exit' to quit.")
    print("====================================")

    while True:
        user_input = input("\nYou: ").strip()

        if user_input.lower() == "exit":
            print("Agent stopped.")
            break

        if not user_input:
            continue

        try:
            answer = run_agent(user_input)
            print("\nAgent:", answer)
        except requests.RequestException as error:
            print("\nOllama connection error:", error)


if __name__ == "__main__":
    main()
