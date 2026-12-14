"""jari-eval: run agent eval cases against the real model + tools and check the answers.
Governance gate: run after any prompt, model or tool change. Exit code 1 if any case fails."""
import argparse
import asyncio
import re
import sys
from pathlib import Path

import yaml

from jari_mcp.agent import run
from jari_mcp import news

CASES = Path(__file__).with_name("cases.yaml")


async def news_fixture(raw: list[dict]) -> str:
    """Run the news classifier on fixture articles, exactly as the live digest would."""
    items = [{"title": news.clean(r["title"], 200), "summary": news.clean(r.get("summary", ""), 300),
              "link": r.get("link", "https://example.org/a"), "date": None, "source": r.get("source", "Test"),
              "region": r.get("region", "Global"), "lang": r.get("lang", "en"), "fixed": None} for r in raw]
    await news.classify(items, "eval")
    return "\n".join(news.format_digest(items, title="Eval"))


async def _main(agent: str | None, repeat: int) -> int:
    cases = [c for c in yaml.safe_load(CASES.read_text()) if not agent or c["agent"] == agent]
    failed = 0
    for c in cases:
        for i in range(repeat):
            if "items" in c:  # fixture mode: fixed fake articles, real model (no network fetch)
                answer = await news_fixture(c["items"])
            else:
                answer = await run(c["agent"], c["task"], "eval")
            bad = [p for p in c.get("must_not", []) if re.search(p, answer)]
            missing = [p for p in c.get("must", []) if not re.search(p, answer)]
            ok = not bad and not missing
            failed += not ok
            print(f"{'PASS' if ok else 'FAIL'}  {c['id']}  run {i + 1}/{repeat}")
            if not ok:
                print(f"   forbidden hit: {bad}  missing: {missing}")
                print("   " + answer[:600].replace("\n", "\n   "))
    total = len(cases) * repeat
    print(f"\n{total - failed}/{total} passed")
    return 1 if failed else 0


def main() -> None:
    p = argparse.ArgumentParser(description="Run agent eval cases")
    p.add_argument("--agent", help="only cases for this agent")
    p.add_argument("--repeat", type=int, default=1, help="runs per case (LLMs vary; use 3 for a gate)")
    a = p.parse_args()
    sys.exit(asyncio.run(_main(a.agent, a.repeat)))


if __name__ == "__main__":
    main()
