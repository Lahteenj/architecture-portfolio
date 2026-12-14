"""claw-agent: a LangChain agent with shell and Python tools, kept in the ai-sandbox zone.

The tools are deliberately powerful, so the boundary is the container: non-root, read-only
filesystem, no capabilities, no route out, and the only reachable service is Ollama.
Work happens in /work (a small tmpfs that disappears when the container stops)."""
import os
import subprocess
import sys

from langchain.agents import create_agent
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(
    model=os.environ.get("MODEL_NAME", "gpt-oss:20b"),
    base_url=os.environ.get("OPENAI_BASE_URL", "http://ollama:11434/v1"),
    api_key=os.environ.get("OPENAI_API_KEY", "none"),
    temperature=0.2,
)


@tool
def shell(command: str) -> str:
    """Execute a shell command inside the sandbox container (working directory /work)."""
    try:
        r = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=30, cwd="/work")
        return ((r.stdout or "") + (r.stderr or ""))[-4000:]
    except Exception as e:  # noqa: BLE001
        return f"Shell error: {e}"


@tool
def python(code: str) -> str:
    """Execute Python code inside the sandbox container and return its local variables."""
    local_vars: dict = {}
    try:
        exec(code, {}, local_vars)  # noqa: S102 - contained by the sandbox, not by Python
        return repr(local_vars)[-4000:]
    except Exception as e:  # noqa: BLE001
        return f"Python error: {e}"


agent = create_agent(llm, tools=[shell, python])

if __name__ == "__main__":
    task = " ".join(sys.argv[1:]) or "Use the shell tool to describe this environment: user, filesystem, network. Summarize."
    result = agent.invoke({"messages": [{"role": "user", "content": task}]})
    print(result["messages"][-1].content)
