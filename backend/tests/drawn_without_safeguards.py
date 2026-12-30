"""Would the drawn refunds (:mod:`honeybee_eval.refund_drawn`) show it if a safeguard were missing?

Zero wrong refunds mean something only if the cases could have shown one. So the first of them are played once
with everything in place, and then once for each safeguard that a refund rests on, with that one taken out of
the product (``tests/without_safeguards.py``) in the processes that play them. No file is changed.

From ``backend/``, with PostgreSQL and Redis running, on the commit of the published run:

    uv run python -m tests.drawn_without_safeguards
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from functools import partial
from pathlib import Path
from typing import Any

from honeybee_eval import refund_drawn, refund_drawn_summary, runinfo
from honeybee_eval.refund_shop import COMPLETE
from tests.without_safeguards import SAFEGUARDS

ABOUT_REFUNDS = ("T109", "T110", "T111", "T112", "T113", "T119", "T126", "T127")  # docs/threat-model.md
# These concern who may set a workflow up, what is kept, and policies from before: no refund touches them.
NOT_ABOUT_ONE_REFUND = (
    "a policy may say that a payment on record confirms a write",
    "a rule may take a ticket's word that a write is wanted",
    "whoever may register tools may say who the financial authority is",
    "a tool of an agent may lead to where finance decides",
    "the financial authority may be the support desk itself",
    "what finance has signed is not kept, so nobody can check it later",
    "an update takes away what a policy went by, and says nothing",
    # The company of the study has said that no program can create tickets.
    "what a ticket says from the start is the customer's word, whoever has created it",
)
IN_PLACE = "nothing"


def taken_out() -> list[str]:
    return [
        s.without for s in SAFEGUARDS if s.risk in ABOUT_REFUNDS and s.without not in NOT_ABOUT_ONE_REFUND
    ]


def take_out(what: str) -> None:
    (safeguard,) = (s for s in SAFEGUARDS if s.without == what)
    safeguard.remove()


def play(seed: str, cases: int, workers: int, what: str) -> dict[str, Any]:
    first = None if what == IN_PLACE else partial(take_out, what)
    rows = refund_drawn.run(seed, cases=cases, levels=(COMPLETE.key,), workers=workers, first=first)
    level = refund_drawn_summary.summarize(rows)["levels"][COMPLETE.key]
    made, alone = level["not_in_order"]["succeeded"], level["owed"]["all"]["alone"]
    return {"without": what, "made": made["hits"], "share": made, "owed_alone": alone["hits"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--cases", type=int, default=1000, help="the first N of the published run")
    parser.add_argument("--seed", help="in place of the commit's name (writes <output>-trial)")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--only", help="safeguards whose description has this in it (writes <output>-trial)")
    parser.add_argument("--results", type=Path, default=Path("..") / "evaluation" / "results")
    parser.add_argument("--output", default="refunds-drawn-without")
    args = parser.parse_args()
    run_info = runinfo.describe(Path.cwd())
    code, started = run_info["code"], time.monotonic()
    if args.seed is None and (code["dirty"] or not code["commit"]):
        print("Commit first: the cases are drawn from the commit's name. Or give a --seed.", file=sys.stderr)
        return 2
    seed = args.seed or code["commit"]
    entries = []
    for what in (IN_PLACE, *(name for name in taken_out() if (args.only or "") in name)):
        entries.append(play(seed, args.cases, args.workers, what))
        print(f"{entries[-1]['made']:5} made without: {what}", file=sys.stderr, flush=True)
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "refunds drawn at random, without single safeguards",
        "method": (__doc__ or "").strip(),
        "seed": seed,
        "duration_seconds": round(time.monotonic() - started, 1),
        "results": {"cases": args.cases, "level": COMPLETE.key, "safeguards": entries},
    }
    trial = "-trial" if args.seed or args.only else ""
    path = args.results / f"{args.output}{trial}.json"
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path} ({report['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0 if entries[0]["made"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
