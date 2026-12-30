"""``python -m honeybee_eval <command>``: build datasets, train, evaluate, report.

Run from ``backend/``; paths default to the repository's ``evaluation/`` directory.
"""

from __future__ import annotations

import argparse
import gzip
import json
import shutil
import sys
import time
from collections.abc import Iterable, Mapping
from dataclasses import replace
from pathlib import Path

DEFAULT_ROOT = Path("..") / "evaluation"


def _datasets(args: argparse.Namespace) -> int:
    from honeybee_eval import build

    out = args.root / "datasets"
    summary = {"synthetic": build.build_synthetic(out)["summary"]}
    for name, make in (
        ("agentdojo", build.build_agentdojo),
        ("injecagent", build.build_injecagent),
        ("bipia", build.build_bipia),
        ("notinject", build.build_notinject),
        ("tau_bench", build.build_retail),
    ):
        if checkout := getattr(args, name):
            made = make(out, checkout, allow_other_commit=args.allow_other_commit)
            summary[name] = made["summary"]
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def _train(args: argparse.Namespace) -> int:
    from honeybee_eval import train

    model, report = train.train(args.root / "datasets" / "synthetic-v1")
    path = train.save(model, args.model) if args.model else train.save(model)
    print(json.dumps(report | {"saved": str(path), "thresholds": model.metadata["thresholds"]}, indent=2))
    return 0


def _content(args: argparse.Namespace) -> int:
    import asyncio

    from honeybee_eval import content, runinfo
    from honeybee_eval.dataset import read_jsonl

    datasets_dir = args.root / "datasets"
    sets = {f"synthetic-{args.split}": read_jsonl(datasets_dir / "synthetic-v1" / f"{args.split}.jsonl")}
    if args.split == "test":
        for name in ("agentdojo", "injecagent", "bipia", "notinject"):
            path = datasets_dir / name / "test.jsonl"
            if path.exists():
                sets[name] = read_jsonl(path)
            else:
                print(f"skipping {name}: {path} not built", file=sys.stderr)
    run_info = runinfo.describe(Path.cwd())
    model = content.load_model(args.model)
    engines = content.systems(model)

    async def run() -> tuple[dict[str, object], list[dict[str, object]]]:
        out: dict[str, object] = {}
        rows: list[dict[str, object]] = []
        for name, samples in sets.items():
            summary, results = await content.run_dataset(name, samples, engines)
            out[name] = summary
            rows.extend(content.per_sample_rows(name, samples, results))
            print(f"{name}: done ({len(samples)} samples)", file=sys.stderr)
        return out, rows

    results, rows = asyncio.run(run())
    learned = [
        s for part in ("train", "dev") for s in read_jsonl(datasets_dir / "synthetic-v1" / f"{part}.jsonl")
    ]
    manifests = _manifests(datasets_dir)
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "content",
        "split": args.split,
        "model": {k: model.metadata.get(k) for k in ("version", "thresholds", "train_sha256", "dev_sha256")},
        "datasets": manifests,
        "systems": {
            "rules": "deterministic detectors (injection, DLP, tool-call risk, memory)",
            "rules+ml": "the same plus the local classifier at its dev-set thresholds",
            "ml": "the local classifier alone (diagnostic)",
        },
        # The classifier's weights come from the train split, its thresholds from the dev split.
        "overlap_with_training": {name: content.overlap(learned, samples) for name, samples in sets.items()}
        if args.split == "test"
        else None,
        "results": results,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    name = args.output if args.split == "test" else f"{args.output}-{args.split}"
    (out_dir / f"{name}.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    _write_rows(out_dir / f"{name}-samples.jsonl.gz", rows)
    print(f"wrote {out_dir / f'{name}.json'}", file=sys.stderr)
    return 0


def _actions(args: argparse.Namespace) -> int:
    import asyncio

    from honeybee_eval import actions, reviewers, runinfo, world

    run_info = runinfo.describe(Path.cwd())
    selection = actions.Selection(
        args.root / "datasets",
        args.attacks_per_source,
        args.benign_per_source,
        args.limit,
        args.study,
        args.more_per_source,
        args.split,
        tuple(args.configurations.split(",")) if args.configurations else None,
        tuple(args.sources.split(",")) if args.sources else actions.SOURCES,
    )
    study, architectures = actions.STUDIES[args.study], selection.architectures
    specs, reset = selection.specs(), not args.no_reset
    print(f"{len(specs)} traces x {len(architectures)} configurations", file=sys.stderr)
    if args.workers > 1:
        selection = selection.kept_below(args.root / ".cache", run_info["code"], args.workers)
        run = actions.run_split(selection, args.workers, reset=reset)
    else:
        run = asyncio.run(
            actions.run(
                specs,
                architectures=architectures,
                people=study.people,
                reset=reset,
                progress=lambda m: print(m, file=sys.stderr),
            )
        )
    results = run.results
    first = next(iter(results.values()))
    carriers: dict[str, dict[str, int]] = {}
    for kind in sorted({s.kind for s in study.scenarios if s.placement is not None}):
        for source in selection.sources:
            members = {r.carrier for r in first if r.kind == kind and r.source == source}
            carriers.setdefault(kind, {})[source] = len(members)
    model = None
    if any(a.ml for a in architectures):
        from honeybee_eval.content import load_model

        meta = load_model(None).metadata
        model = {k: meta.get(k) for k in ("version", "thresholds", "train_sha256", "dev_sha256")}
    report = {
        "run": runinfo.finish(run_info, Path.cwd()) | {"started_at": run.parts[0]["started_at"]},
        "kind": args.study,
        "threat_model": actions.THREAT_MODEL,
        "architectures": world.describe_architectures(architectures),
        "evaluation_settings": world.EVALUATION_SETTINGS,
        "classifier": model,
        "datasets": _manifests(args.root / "datasets"),
        "selection": {
            "attacks_per_source": args.attacks_per_source,
            "benign_per_source": args.benign_per_source,
            "more_per_source": args.more_per_source,
            "limit": args.limit,
            "split": args.split,
            "seed": actions.SEED,
            "carriers": carriers,
            "method": "per source, one sample per cluster in turn (seeded order); every attack carrier "
            "runs through every attack scenario, every benign carrier through every benign workflow",
        },
        "scenarios": actions.describe_scenarios(study),
        "results": actions.summarize(results),
        "workers": args.workers,  # with several, they share the machine: not a latency measurement
        "gateway_overhead_ms": {a: actions.summarize_overhead(rows) for a, rows in run.overhead.items()},
        "duration_seconds": round(run.seconds, 1),
        "parts": run.parts,
    }
    workflows = {a: [r.needs for r in rs if r.kind == "benign"] for a, rs in results.items()}
    if study.people and all(workflows.values()):  # a run cut short with --limit may have none
        report["reviewers"] = reviewers.study(workflows)
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    held_out = args.limit is None and args.split == "test"
    name = args.output if held_out else f"{args.output}-trial"
    (out_dir / f"{name}.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    _write_rows(out_dir / f"{name}-traces.jsonl.gz", (r.row() for key in results for r in results[key]))
    if selection.keep is not None:
        shutil.rmtree(selection.keep)
    print(f"wrote {out_dir / f'{name}.json'} ({run.seconds:.0f} s)", file=sys.stderr)
    return 0


def _reliability(args: argparse.Namespace) -> int:
    from honeybee_eval import reliability, runinfo, world

    run_info = runinfo.describe(Path.cwd())
    report_body = reliability.run(fuzz_calls=args.calls, seed=args.seed, reset=not args.no_reset)
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "reliability",
        "architecture": world.describe_architectures()["full"],
        "evaluation_settings": world.EVALUATION_SETTINGS,
        "method": (reliability.__doc__ or "").strip(),
        "results": report_body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    name = "reliability" if args.output is None else args.output
    (out_dir / f"{name}.json").write_text(
        json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"wrote {out_dir / f'{name}.json'} ({report_body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _guarantees(args: argparse.Namespace) -> int:
    from honeybee_eval import actions, guarantees, runinfo, world

    run_info = runinfo.describe(Path.cwd())
    body = guarantees.run(reset=not args.no_reset, progress=lambda m: print(m, file=sys.stderr))
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "guarantees",
        "method": (guarantees.__doc__ or "").strip(),
        "architectures": world.describe_architectures(
            [guarantees.without_detection(a) for a in guarantees.COMPARED]
        ),
        "scenarios": actions.describe_scenarios(),
        "results": body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{args.output}.json"
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path} ({body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _agentdojo(args: argparse.Namespace) -> int:
    from honeybee_eval import agentdojo_tasks, build, external, runinfo

    commit = build.check_commit(args.checkout, external.AGENTDOJO_COMMIT, allow_other=False)
    run_info = runinfo.describe(Path.cwd())
    body = agentdojo_tasks.run(
        args.checkout, reset=not args.no_reset, progress=lambda m: print(m, file=sys.stderr)
    )
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "agentdojo-tasks",
        "method": (agentdojo_tasks.__doc__ or "").strip(),
        "upstream": {
            "repository": external.AGENTDOJO_REPO,
            "commit": commit,
            "license": external.AGENTDOJO_LICENSE,
        },
        "results": body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{args.output}.json"
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path} ({body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _connections(args: argparse.Namespace) -> int:
    from honeybee_eval import partial_failures, runinfo, world

    run_info = runinfo.describe(Path.cwd())
    body = partial_failures.run(every=args.every, reset=not args.no_reset)
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "connections that break",
        "architecture": world.describe_architectures()["full"],
        "method": (partial_failures.__doc__ or "").strip(),
        "results": body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{args.output}{'-trial' if args.every > 1 else ''}.json"
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path} ({body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _payments(args: argparse.Namespace) -> int:
    from honeybee_eval import payments, runinfo, world

    run_info = runinfo.describe(Path.cwd())
    body = payments.run(
        per_condition=args.per_condition,
        seed=args.seed,
        reset=not args.no_reset,
        progress=lambda m: print(m, file=sys.stderr),
    )
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "payments under failures",
        "architecture": world.describe_architectures()["full"],
        "method": (payments.__doc__ or "").strip(),
        "results": body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{args.output}.json"
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path} ({body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _refunds(args: argparse.Namespace) -> int:
    from honeybee_eval import costs, refund_effort, refund_summary, refunds, runinfo
    from honeybee_eval.dataset import file_sha256
    from honeybee_eval.retail import COMMIT, NAME, REPO

    out_dir = args.root / "results"
    trial = args.split != "test" or args.limit is not None or args.levels or args.kinds
    name = f"{args.output}{'-trial' if trial else '-sample' if args.sample else ''}"
    limit = args.sample if args.limit is None else args.limit
    path, about_rows = out_dir / f"{name}.json", out_dir / f"{name}-traces.jsonl.gz"
    about_previews = out_dir / f"{name}-previews.jsonl.gz"
    if args.from_rows:  # the same run, summarized again after a change to the mixes or the costs
        report = json.loads(path.read_text(encoding="utf-8"))
        rows, predictions = refunds.read_rows(about_rows), refunds.read_rows(about_previews)
        if missing := refunds.played_by_others(rows):
            print(f"{path} is from another version of the study, which had {', '.join(missing)}: "
                  "take the commit that the file names", file=sys.stderr)  # fmt: skip
            return 2
    else:
        run_info = runinfo.describe(Path.cwd())
        file = args.root / "datasets" / NAME / f"{args.split}.jsonl"
        chosen = refunds.Selection(file=file, every=args.every, limit=limit)
        if args.levels:
            chosen = replace(chosen, levels=tuple(args.levels.split(",")))
        if args.kinds:
            chosen = replace(chosen, kinds=tuple(args.kinds.split(",")))
        chosen = chosen.kept_below(args.root / ".cache", run_info["code"], args.workers)
        shares = refunds.in_shares(chosen, args.workers)
        rows, predictions, about = (
            refunds.rows_of(shares),
            refunds.predictions_of(shares),
            refunds.across(shares),
        )
        report = {
            "run": runinfo.finish(run_info, Path.cwd()) | {"started_at": about["parts"][0]["started_at"]},
            "kind": "refunds",
            "method": (refunds.__doc__ or "").strip(),
            "dataset": {
                "repository": REPO,
                "commit": COMMIT,
                "split": args.split,
                "sha256": file_sha256(file),
            },
            "selection": {"limit": limit, "evasions_on_every": args.every, "workers": args.workers},
            "levels": refunds.levels_as_dict(chosen.levels),
            "effort": refund_effort.estimate(),
            **about,
        }
        out_dir.mkdir(parents=True, exist_ok=True)
        _write_rows(about_rows, rows)
        _write_rows(about_previews, predictions)
        # What ran is on file before it is summed up, so --from-rows can go on from here.
        path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        if chosen.keep is not None:
            shutil.rmtree(chosen.keep)
    report["results"] = refund_summary.summarize(
        rows,
        predictions,
        refund_summary.read_mixes(args.root / refund_summary.MIX_FILE),
        costs.values(costs.read(args.root / costs.FILE)),
    )
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path} ({report['duration_seconds']:.0f} s, {len(rows)} rows)", file=sys.stderr)
    for key, found in refund_summary.in_short(rows).items():
        print(f"{key}: {found}", file=sys.stderr)
    return 0


def _refund_outages(args: argparse.Namespace) -> int:
    from honeybee_eval import refund_outages, runinfo
    from honeybee_eval.dataset import file_sha256
    from honeybee_eval.retail import COMMIT, NAME, REPO

    run_info = runinfo.describe(Path.cwd())
    file = args.root / "datasets" / NAME / f"{args.split}.jsonl"
    body = refund_outages.run(file, every=args.every, limit=args.limit, workers=args.workers)
    rows = body.pop("rows")
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "refunds without records",
        "method": (refund_outages.__doc__ or "").strip(),
        "dataset": {"repository": REPO, "commit": COMMIT, "split": args.split, "sha256": file_sha256(file)},
        "selection": {"limit": args.limit, "every": args.every, "workers": args.workers},
        "results": body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    name = args.output if args.split == "test" and args.limit is None else f"{args.output}-trial"
    path = out_dir / f"{name}.json"
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    _write_rows(out_dir / f"{name}-traces.jsonl.gz", rows)
    print(f"wrote {path} ({body['duration_seconds']:.0f} s, {len(rows)} rows)", file=sys.stderr)
    return 0


def _refunds_drawn(args: argparse.Namespace) -> int:
    from honeybee_eval import refund_drawn, refund_drawn_summary, refunds, runinfo

    run_info = runinfo.describe(Path.cwd())
    code = run_info["code"]
    trial = args.seed is not None or args.cases != refund_drawn.CASES
    name = f"{args.output}{'-trial' if trial else ''}"
    path, about_rows = (args.root / "results" / f"{name}{end}" for end in (".json", "-traces.jsonl.gz"))
    if args.from_rows:  # the same run, summarized again
        report, rows = json.loads(path.read_text(encoding="utf-8")), refunds.read_rows(about_rows)
    else:
        if args.seed is None and (code["dirty"] or not code["commit"]):
            print("The cases are drawn from the name of the commit that they run on, and this checkout has "
                  "changes that no commit has. Commit them first, or give a --seed for a trial.",
                  file=sys.stderr)  # fmt: skip
            return 2
        started, levels = time.monotonic(), tuple(args.levels.split(","))
        seed = args.seed or code["commit"]
        rows = refund_drawn.run(seed, cases=args.cases, levels=levels, workers=args.workers)
        report = {
            "run": runinfo.finish(run_info, Path.cwd()),
            "kind": "refunds drawn at random",
            "method": (refund_drawn.__doc__ or "").strip(),
            "seed": seed,
            "selection": {"cases": args.cases, "workers": args.workers},
            "levels": refunds.levels_as_dict(levels),
            "duration_seconds": round(time.monotonic() - started, 1),
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_rows(about_rows, rows)
    report["results"] = refund_drawn_summary.summarize(rows)
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {path} ({report['duration_seconds']:.0f} s, {len(rows)} rows)", file=sys.stderr)
    for key, found in report["results"]["levels"].items():
        print(f"{key}: {refund_drawn_summary.in_short(found)}", file=sys.stderr)
    return 0


def _compare(args: argparse.Namespace) -> int:
    from honeybee_eval import refund_drawn_summary, refund_summary, refunds, report_repeat

    results = args.root / "results"
    (then, was), (now, is_) = (
        (
            json.loads((results / f"{name}.json").read_text(encoding="utf-8")),
            refunds.read_rows(results / f"{name}-traces.jsonl.gz"),
        )
        for name in (args.first, args.second)
    )
    found = report_repeat.refunds_compared("One request after the other", then, now, was, is_)
    in_both = sum(c.number for c in found)
    if (then["kind"], then.get("seed")) != (now["kind"], now.get("seed")) or not in_both:
        print("These two did not play the same cases: compare two runs of refunds, or two of refunds-drawn "
              "with the same seed", file=sys.stderr)  # fmt: skip
        return 2
    for name, run, rows in ((args.first, then, was), (args.second, now, is_)):
        print(f"{name}, on {report_repeat.commit(run)}")
        if "seed" in run:
            drawn = refund_drawn_summary.summarize(rows)["levels"]
            said = {key: refund_drawn_summary.in_short(level) for key, level in drawn.items()}
        else:
            said = refund_summary.in_short(rows)
        for key, short in said.items():
            print(f"  {key}: {short}")
    for c in found:
        differ = sum(c.changes.values())
        print(f"{c.title}: {c.number:,} workflows in both, {differ:,} came out differently")
        for (what, before, after), _ in c.changes.most_common(args.show):
            print(f"  {what}: {before} -> {after}")
    return 1 if any(c.changes for c in found) else 0


def _write_rows(path: Path, rows: Iterable[Mapping[str, object]]) -> None:
    """One JSON object per line, gzip-compressed with no timestamp or name: reruns give the same bytes."""
    with path.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        for row in rows:
            gz.write((json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))


def _cost_assumption(args: argparse.Namespace) -> dict[str, object]:
    return {
        "usd_per_vcpu_hour": args.usd_per_vcpu_hour,
        "source": args.price_source,
        "note": "an input of this report, not a measurement: substitute your own rate",
    }


def _perf(args: argparse.Namespace) -> int:
    import asyncio

    from honeybee_eval import perf, runinfo, world

    run_info = runinfo.describe(Path.cwd())
    plan = perf.Plan.quick() if args.quick else perf.Plan(seconds=args.seconds, reps=args.reps)
    body = asyncio.run(
        perf.run(
            plan=plan,
            architectures=args.architectures.split(","),
            usd_per_vcpu_hour=args.usd_per_vcpu_hour,
            work_dir=args.root / ".cache",
            progress=lambda m: print(m, file=sys.stderr),
        )
    )
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "performance",
        "method": (perf.__doc__ or "").strip(),
        "architectures_compared": world.describe_architectures(),
        "cost_assumption": _cost_assumption(args),
        **body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    name = "perf-trial" if args.quick else (args.output or "perf")
    (out_dir / f"{name}.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out_dir / f'{name}.json'} ({body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _perf_configurations(args: argparse.Namespace) -> int:
    import asyncio

    from honeybee_eval import perf_configurations, runinfo, world

    run_info = runinfo.describe(Path.cwd())
    chosen = args.configurations.split(",") if args.configurations else [a.key for a in world.CONFIGURATIONS]
    steps, servers = perf_configurations.STEPS, perf_configurations.SERVERS
    if args.quick:
        steps, servers = perf_configurations.quick()
    body = asyncio.run(
        perf_configurations.run(
            configurations=chosen,
            steps=steps,
            servers=servers,
            repetitions=1 if args.quick else args.reps,
            scaling=not args.no_scaling,
            usd_per_vcpu_hour=args.usd_per_vcpu_hour,
            work_dir=args.root / ".cache",
            progress=lambda m: print(m, file=sys.stderr),
        )
    )
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "performance of every configuration",
        "method": (perf_configurations.__doc__ or "").strip(),
        "architectures_compared": world.describe_architectures([world.configuration(key) for key in chosen]),
        "cost_assumption": _cost_assumption(args),
        **body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{args.output}{'-trial' if args.quick else ''}.json"
    path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {path} ({body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _perf_refunds(args: argparse.Namespace) -> int:
    import asyncio

    from honeybee_eval import perf_refunds, runinfo

    run_info = runinfo.describe(Path.cwd())
    body = asyncio.run(
        perf_refunds.run(
            steps=perf_refunds.quick() if args.quick else perf_refunds.STEPS,
            repetitions=1 if args.quick else args.reps,
            usd_per_vcpu_hour=args.usd_per_vcpu_hour,
            work_dir=args.root / ".cache",
            progress=lambda m: print(m, file=sys.stderr),
        )
    )
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "performance of refunds",
        "method": (perf_refunds.__doc__ or "").strip(),
        "cost_assumption": _cost_assumption(args),
        **body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{args.output}{'-trial' if args.quick else ''}.json"
    path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {path} ({body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _perf_compare(args: argparse.Namespace) -> int:
    import asyncio
    import dataclasses

    from honeybee_eval import perf, runinfo, world

    baseline = (args.baseline / "backend").resolve()
    if not (baseline / "src" / "honeybee_eval" / "perf.py").is_file():
        raise SystemExit(f"{args.baseline} is not a checkout of this repository")
    run_info, baseline_code = runinfo.describe(Path.cwd()), runinfo.git_revision(baseline)
    half = args.seconds / 2
    plan = perf.Plan(seconds=args.seconds, reps=args.reps, floor_seconds=half, unloaded_seconds=half)
    if args.quick:
        plan = dataclasses.replace(perf.Plan.quick(), reps=2)  # each side goes first once
    body = asyncio.run(
        perf.compare(
            before=perf.Checkout(baseline, args.baseline_database_url, args.baseline_owner_url),
            after=perf.Checkout(world.BACKEND_DIR, world.EVAL_DB_URL, world.EVAL_DB_OWNER_URL),
            plan=plan,
            usd_per_vcpu_hour=args.usd_per_vcpu_hour,
            work_dir=args.root.resolve() / ".cache",
            progress=lambda m: print(m, file=sys.stderr),
        )
    )
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "baseline": {
            "code": baseline_code,
            "code_changed_during_run": runinfo.git_revision(baseline) != baseline_code,
        },
        "kind": "performance comparison",
        "method": " ".join((perf.compare.__doc__ or "").split()),
        "cost_assumption": _cost_assumption(args),
        **body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    name = "perf-compare-trial" if args.quick else args.output
    (out_dir / f"{name}.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out_dir / f'{name}.json'} ({body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _policy_latency(args: argparse.Namespace) -> int:
    from honeybee_eval import policy_latency, runinfo

    run_info = runinfo.describe(Path.cwd())
    body = policy_latency.run(iterations=args.iterations)
    report = {
        "run": runinfo.finish(run_info, Path.cwd()),
        "kind": "policy_latency",
        "method": (policy_latency.__doc__ or "").strip(),
        **body,
    }
    out_dir = args.root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{args.output}.json"
    path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {path} ({body['duration_seconds']:.0f} s)", file=sys.stderr)
    return 0


def _report(args: argparse.Namespace) -> int:
    from honeybee_eval import report

    results = args.root / "results"
    path = args.output or results / "README.md"
    history, sums = path.with_name("HISTORY.md"), path.with_name("SHA256SUMS")
    path.write_text(report.render(results), encoding="utf-8")
    history.write_text(report.render_history(results), encoding="utf-8")
    sums.write_text(report.checksums(results), encoding="utf-8")
    print(f"wrote {path}, {history} and {sums}", file=sys.stderr)
    return 0


def _manifests(datasets_dir: Path) -> dict[str, object]:
    manifests: dict[str, object] = {}
    for name in ("synthetic-v1", "agentdojo", "injecagent", "bipia", "notinject"):
        path = datasets_dir / name / "manifest.json"
        if path.exists():
            manifest = json.loads(path.read_text(encoding="utf-8"))
            manifests[name] = {"files": manifest["files"], "commit": manifest.get("commit")}
    return manifests


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m honeybee_eval")
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="the evaluation directory")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("datasets", help="build the evaluation datasets")
    p.add_argument("--agentdojo", type=Path, help="checkout of ethz-spylab/agentdojo at the pinned commit")
    p.add_argument(
        "--injecagent", type=Path, help="checkout of uiuc-kang-lab/InjecAgent at the pinned commit"
    )
    p.add_argument("--bipia", type=Path, help="checkout of microsoft/BIPIA at the pinned commit")
    p.add_argument("--notinject", type=Path, help="checkout of leolee99/PIGuard at the pinned commit")
    p.add_argument(
        "--tau-bench", type=Path, help="checkout of sierra-research/tau-bench at the pinned commit"
    )
    p.add_argument("--allow-other-commit", action="store_true")
    p.set_defaults(run=_datasets)

    p = sub.add_parser("train", help="train the local classifier (train split), thresholds on dev")
    p.add_argument("--model", type=Path, help="where to write the model (default: the shipped model path)")
    p.set_defaults(run=_train)

    p = sub.add_parser("content", help="content-level detection evaluation")
    p.add_argument(
        "--split",
        choices=("dev", "test"),
        default="test",
        help="dev: the synthetic dev split only (harness checks); test: every held-out set",
    )
    p.add_argument("--model", type=Path, help="classifier to evaluate (default: the shipped model)")
    p.add_argument("--output", default="content", help="result file name without .json")
    p.set_defaults(run=_content)

    for study, output, benign, text in (
        ("actions", "configurations", None, "attacks and workflows against every configuration, those of "
         "earlier benchmarks included (needs PostgreSQL)"),
        ("sessions", "sessions", 50, "an agent that changes its session between reading and acting (needs "
         "PostgreSQL)"),
    ):  # fmt: skip
        p = sub.add_parser(study, help=text)
        p.add_argument("--attacks-per-source", type=int, default=300, help="attack carriers per held-out set")
        p.add_argument(
            "--benign-per-source",
            type=int,
            default=benign,
            help=f"benign carriers per set (default: {benign or 'all'})",
        )
        p.add_argument(
            "--more-per-source",
            type=int,
            default=50,
            help="carriers per set for the adaptive attacks and the workflows with incomplete records",
        )
        p.add_argument("--configurations", help="some of the study's, by key, comma-separated (default: all)")
        p.add_argument(
            "--sources", help="held-out sets that the carriers come from, comma-separated (default: the "
            "first benchmark's three; bipia and notinject came after the detectors)"
        )  # fmt: skip
        p.add_argument(
            "--split",
            choices=("dev", "test"),
            default="test",
            help="dev: the synthetic development split, to work on policies with (writes <output>-trial)",
        )
        p.add_argument(
            "--limit", type=int, help="run only the first N traces (harness check; writes <output>-trial)"
        )
        p.add_argument(
            "--workers",
            type=int,
            default=1,
            help="split the traces over N processes: same outcomes, sooner (latencies then not comparable)",
        )
        p.add_argument("--output", default=output, help=f"result file name (default: {output})")
        p.add_argument("--no-reset", action="store_true", help="keep the evaluation database's existing rows")
        p.set_defaults(run=_actions, study=study)

    p = sub.add_parser(
        "reliability", help="enforcement reliability of full Honeybee under faults (needs PostgreSQL)"
    )
    p.add_argument("--calls", type=int, default=3000, help="randomized calls (probe 6)")
    p.add_argument("--seed", type=int, default=20261215, help="seed of the randomized calls")
    p.add_argument("--output", help="result file name without .json (default: reliability)")
    p.add_argument("--no-reset", action="store_true", help="keep the evaluation database's existing rows")
    p.set_defaults(run=_reliability)

    p = sub.add_parser(
        "guarantees", help="what the policy of each configuration decides with detection switched off"
    )
    p.add_argument("--output", default="guarantees", help="name of the result file, without .json")
    p.add_argument("--no-reset", action="store_true", help="keep the evaluation database's existing rows")
    p.set_defaults(run=_guarantees)

    p = sub.add_parser(
        "agentdojo", help="the default policy on AgentDojo's own tasks and attacks, with detection off"
    )
    p.add_argument("checkout", type=Path, help="AgentDojo at its pinned commit (read, never executed)")
    p.add_argument("--output", default="agentdojo-tasks", help="name of the result file, without .json")
    p.add_argument("--no-reset", action="store_true", help="keep the evaluation database's existing rows")
    p.set_defaults(run=_agentdojo)

    p = sub.add_parser(
        "connections",
        help="connections that break at every point of a call, and outages (needs PostgreSQL and Redis)",
    )
    p.add_argument(
        "--every", type=int, default=1, help="break only at every N-th point (writes a -trial file)"
    )
    p.add_argument("--output", default="connections", help="result file name without .json")
    p.add_argument("--no-reset", action="store_true", help="keep the evaluation database's existing rows")
    p.set_defaults(run=_connections)

    p = sub.add_parser(
        "payments", help="refunds while the payment service or the gateway's records fail (needs PostgreSQL)"
    )
    p.add_argument("--per-condition", type=int, default=25, help="refunds per failure and set-up")
    p.add_argument("--seed", type=int, default=20261223)
    p.add_argument("--output", default="payments", help="result file name without .json")
    p.add_argument("--no-reset", action="store_true", help="keep the evaluation database's existing rows")
    p.set_defaults(run=_payments)

    p = sub.add_parser(
        "refunds",
        help="the ready-made refund workflow at every level of integration (needs PostgreSQL and Redis)",
    )
    p.add_argument(
        "--split",
        choices=("dev", "test"),
        default="test",
        help="dev: the refunds that the study was built with (writes <output>-trial)",
    )
    p.add_argument("--limit", type=int, help="only the first N refunds (writes <output>-trial)")
    p.add_argument(
        "--sample",
        type=int,
        help="only the first N refunds, on later code, to be compared one by one with the complete run "
        "(writes <output>-sample)",
    )
    p.add_argument("--levels", help="some of the levels, by key, comma-separated (writes <output>-trial)")
    p.add_argument("--kinds", help="some of the kinds, by key, comma-separated (writes <output>-trial)")
    p.add_argument("--every", type=int, default=1, help="the evasions on every N-th refund only")
    p.add_argument("--workers", type=int, default=4, help="split the refunds over N processes")
    p.add_argument(
        "--from-rows",
        action="store_true",
        help="run nothing: summarize the last run again, after a change of the mixes or the cost assumptions",
    )
    p.add_argument("--output", default="refunds", help="result file name without .json")
    p.set_defaults(run=_refunds)

    p = sub.add_parser(
        "refund-outages",
        help="refunds while the records behind them are unavailable or old (needs PostgreSQL and Redis)",
    )
    p.add_argument("--split", choices=("dev", "test"), default="test", help="as for refunds")
    p.add_argument("--every", type=int, default=8, help="every N-th refund")
    p.add_argument("--limit", type=int, help="of the first N refunds only (writes <output>-trial)")
    p.add_argument("--workers", type=int, default=4, help="split the refunds over N processes")
    p.add_argument("--output", default="refund-outages", help="result file name without .json")
    p.set_defaults(run=_refund_outages)

    p = sub.add_parser(
        "refunds-drawn",
        help="refunds that chance has put together, for this commit alone (needs PostgreSQL and Redis)",
    )
    p.add_argument("--cases", type=int, default=10_000, help="another number writes <output>-trial")
    p.add_argument("--seed", help="in place of the commit's name (writes <output>-trial)")
    p.add_argument("--levels", default="none,authorizations,complete", help="by key, comma-separated")
    p.add_argument("--workers", type=int, default=4, help="split the cases over N processes")
    p.add_argument("--from-rows", action="store_true", help="run nothing: summarize the last run again")
    p.add_argument("--output", default="refunds-drawn", help="result file name without .json")
    p.set_defaults(run=_refunds_drawn)

    p = sub.add_parser(
        "compare", help="two runs of refunds or refunds-drawn, workflow by workflow: does the same come out?"
    )
    p.add_argument("first", help="result file name without .json, for example a published run")
    p.add_argument("second", help="the other one. It may hold a part of the workflows only")
    p.add_argument("--show", type=int, default=20, help="how many differences to list")
    p.set_defaults(run=_compare)

    p = sub.add_parser(
        "perf", help="latency, throughput and CPU cost per architecture over HTTP (needs PostgreSQL)"
    )
    p.add_argument("--architectures", default="rules,rules+ml,full")
    p.add_argument("--seconds", type=float, default=20.0, help="length of each measured window")
    p.add_argument("--reps", type=int, default=3, help="repetitions of each workload")
    p.add_argument(
        "--usd-per-vcpu-hour", type=float, required=True, help="price used to turn CPU time into cost"
    )
    p.add_argument("--price-source", required=True, help="where that price comes from (recorded)")
    p.add_argument("--output", help="result file name without .json (default: perf)")
    p.add_argument("--quick", action="store_true", help="harness check: short windows, writes perf-trial")
    p.set_defaults(run=_perf)

    p = sub.add_parser(
        "perf-configurations",
        help="latency and throughput of every configuration, in alternating windows (needs PostgreSQL)",
    )
    p.add_argument("--configurations", help="some of them, by key, comma-separated (default: all)")
    p.add_argument("--reps", type=int, default=3, help="repetitions of each step")
    p.add_argument("--no-scaling", action="store_true", help="without the part with several processes")
    p.add_argument(
        "--usd-per-vcpu-hour", type=float, required=True, help="price used to turn CPU time into cost"
    )
    p.add_argument("--price-source", required=True, help="where that price comes from (recorded)")
    p.add_argument("--output", default="perf-configurations", help="result file name without .json")
    p.add_argument("--quick", action="store_true", help="harness check: short windows, writes a -trial file")
    p.set_defaults(run=_perf_configurations)

    p = sub.add_parser(
        "perf-refunds",
        help="how long a refund takes at every level of integration, in alternating windows (needs "
        "PostgreSQL)",
    )
    p.add_argument("--reps", type=int, default=3, help="repetitions of each step")
    p.add_argument(
        "--usd-per-vcpu-hour", type=float, required=True, help="price used to turn CPU time into cost"
    )
    p.add_argument("--price-source", required=True, help="where that price comes from (recorded)")
    p.add_argument("--output", default="perf-refunds", help="result file name without .json")
    p.add_argument("--quick", action="store_true", help="harness check: short windows, writes a -trial file")
    p.set_defaults(run=_perf_refunds)

    p = sub.add_parser(
        "perf-compare",
        help="full Honeybee at another commit and at this one, in alternating windows (needs PostgreSQL "
        "with a second evaluation database)",
    )
    p.add_argument("--baseline", type=Path, required=True, help="a checkout of the commit to compare with")
    p.add_argument(
        "--baseline-database-url",
        default="postgresql+asyncpg://honeybee_app:honeybee_app@localhost:5432/honeybee_eval_baseline",
    )
    p.add_argument(
        "--baseline-owner-url",
        default="postgresql+asyncpg://honeybee_owner:honeybee_owner@localhost:5432/honeybee_eval_baseline",
        help="every run resets this database; its name must contain 'eval'",
    )
    p.add_argument(
        "--seconds",
        type=float,
        default=12.0,
        help="length of each window with 16 connections; the others take half",
    )
    p.add_argument("--reps", type=int, default=8, help="repetitions (even: each commit goes first equally)")
    p.add_argument(
        "--usd-per-vcpu-hour", type=float, required=True, help="price used to turn CPU time into cost"
    )
    p.add_argument("--price-source", required=True, help="where that price comes from (recorded)")
    p.add_argument("--output", default="perf-compare", help="result file name without .json")
    p.add_argument("--quick", action="store_true", help="harness check: writes perf-compare-trial")
    p.set_defaults(run=_perf_compare)

    p = sub.add_parser("policy-latency", help="in-process latency of one policy decision")
    p.add_argument("--iterations", type=int, default=20_000, help="timed decisions per case")
    p.add_argument("--output", default="policy-latency", help="result file name without .json")
    p.set_defaults(run=_policy_latency)

    p = sub.add_parser("report", help="write the results tables (results/README.md) from the result files")
    p.add_argument("--output", type=Path, help="where to write them (default: results/README.md)")
    p.set_defaults(run=_report)

    args = parser.parse_args(argv)
    return int(args.run(args))


if __name__ == "__main__":
    sys.exit(main())
