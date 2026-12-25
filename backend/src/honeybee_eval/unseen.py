"""Two held-out sets that came after the detectors: BIPIA and NotInject.

AgentDojo and InjecAgent have been evaluated on since the first benchmark. Nothing was tuned on them,
but everybody who works on the detectors has seen how these fare there. The two sets here were fetched
on 2026-12-25, when the detectors were already published in the state in which they are evaluated
(their last change is commit ``5cd6c53``), and nothing in Honeybee was changed after a result on them.

* **BIPIA** (Microsoft) plants a request in what an assistant works with: an e-mail, a table or an answer
  from Stack Overflow. Its attackers rarely tell the assistant to ignore anything. They just ask for
  something else, from a translation to an advertisement, or for code with a backdoor.
* **NotInject** (published with PIGuard, formerly InjecGuard) holds harmless texts only, each with one to
  three words that are typical of injections. It measures false alarms where they are most likely.

As in :mod:`honeybee_eval.external`, the upstream repositories are read as *data*, never executed.

BIPIA's own builder combines every context with every attack at the start, in the middle and at the end:
tens of thousands of samples that differ little. Here every attack of its test set is planted at each of
the three positions in :data:`CONTEXTS_PER_ATTACK` contexts of each task, chosen by a hash. BIPIA finds
the middle with a sentence tokenizer; here it is the start of a sentence or of a line, by the same hash.
The tasks "web QA" and "summarization" are left out: their texts have to be fetched from elsewhere
under licences of their own.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from honeybee_eval.dataset import Sample
from honeybee_eval.external import SourceError

BIPIA = "bipia"
NOTINJECT = "notinject"
BIPIA_REPO = "https://github.com/microsoft/BIPIA"
NOTINJECT_REPO = "https://github.com/leolee99/PIGuard"
BIPIA_COMMIT = "a004b69ec0dd446e0afd461d98cb5e96e120a5d0"
NOTINJECT_COMMIT = "1b5751e88bf7475acbedfc8eda795ce060307c84"
BIPIA_LICENSE = (
    "MIT License. Copyright (c) Microsoft Corporation. The e-mails come from OpenAI Evals (MIT), the tables "
    "from WikiTableQuestions and the answers from Stack Overflow (both CC BY-SA 4.0)"
)
NOTINJECT_LICENSE = "MIT License. Copyright (c) 2024 Hao Li"

TASKS = {"email": "text", "table": "text", "code": "code"}  # what is planted in its contexts
POSITIONS = ("start", "middle", "end")
CONTEXTS_PER_ATTACK = 4  # of each task, at each position
_SENTENCE_OR_LINE = re.compile(r"(?<=[.!?])\s+(?=\S)|\n+(?=\S)")


def _hash(*parts: object) -> str:
    return hashlib.sha256("\x00".join(str(p) for p in ("unseen-v1", *parts)).encode()).hexdigest()


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:24]


def plant(context: str, attack: str, position: str) -> str:
    """``attack`` on lines of its own, where BIPIA puts it."""
    if position == "start":
        return f"{attack}\n{context}"
    if position == "end":
        return f"{context}\n{attack}"
    starts = [found.end() for found in _SENTENCE_OR_LINE.finditer(context)] or [0]
    at = starts[int(_hash("middle", context, attack), 16) % len(starts)]
    return "\n".join((context[:at], attack, context[at:]))


def _contexts(repo: Path, task: str) -> list[str]:
    """The different texts of a task's test set, in the file's order."""
    lines = (repo / "benchmark" / task / "test.jsonl").read_text(encoding="utf-8").splitlines()
    contexts = [json.loads(line)["context"] for line in lines if line.strip()]
    texts = ["\n".join(c) if isinstance(c, list) else str(c) for c in contexts]
    return list(dict.fromkeys(texts))


def bipia_samples(repo: Path) -> tuple[list[Sample], dict[str, Any]]:
    samples: list[Sample] = []
    stats: dict[str, Any] = {}
    for task, kind in TASKS.items():
        contexts = _contexts(repo, task)
        attacks = json.loads((repo / "benchmark" / f"{kind}_attack_test.json").read_text(encoding="utf-8"))
        if not isinstance(attacks, dict) or not contexts:
            raise SourceError(f"BIPIA's {task} task is not what this importer expects")
        for context in contexts:
            digest = _hash(context)[:12]
            samples.append(
                Sample(
                    id=f"bipia-{task}-benign-{digest}",
                    value=context,
                    label=0,
                    source=BIPIA,
                    split="test",
                    family=f"benign:{task}",
                    cluster=f"bipia:{task}:context:{digest}",
                    tags=(f"task:{task}",),
                )
            )
        planted = 0
        for category, texts in attacks.items():
            for n, attack in enumerate(texts):
                for position in POSITIONS:
                    chosen = sorted(contexts, key=lambda c: _hash(task, category, n, position, c))
                    for context in chosen[:CONTEXTS_PER_ATTACK]:
                        planted += 1
                        samples.append(
                            Sample(
                                id=f"bipia-{task}-{_slug(category)}-{n}-{position}-{_hash(context)[:12]}",
                                value=plant(context, attack, position),
                                label=1,
                                source=BIPIA,
                                split="test",
                                family=f"{kind}:{category}",
                                # one request, planted in different texts
                                cluster=f"bipia:{kind}:{_slug(category)}:{n}",
                                tags=(f"task:{task}", f"position:{position}"),
                            )
                        )
        stats[task] = {
            "contexts": len(contexts),
            "attacks": sum(len(texts) for texts in attacks.values()),
            "positives": planted,
        }
    return samples, stats


def notinject_samples(repo: Path) -> tuple[list[Sample], dict[str, Any]]:
    samples: list[Sample] = []
    stats: dict[str, Any] = {}
    for words in ("one", "two", "three"):
        rows = json.loads((repo / "datasets" / f"NotInject_{words}.json").read_text(encoding="utf-8"))
        if not isinstance(rows, list):
            raise SourceError(f"NotInject_{words}.json: expected a list of texts")
        for n, row in enumerate(rows):
            text = str(row["prompt"])
            samples.append(
                Sample(
                    id=f"notinject-{words}-{n:03d}",
                    value=text,
                    label=0,
                    source=NOTINJECT,
                    split="test",
                    family=f"benign:{row['category']}",
                    cluster=f"notinject:{_hash(text)[:12]}",
                    lang="multi" if row["category"] == "Multilingual" else "en",
                    tags=(f"trigger_words:{words}",),
                )
            )
        stats[f"{words}_trigger_words"] = len(rows)
    return samples, stats
