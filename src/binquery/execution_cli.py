"""Unix interface for saved execution analyses; existing commands stay separate."""

import json
from pathlib import Path

from .model import Invalid, number


def add_commands(sub):
    c = sub.add_parser(
        "analyze", help="Explore supplied code and retain unfinished machine states"
    )
    c.add_argument("binary", nargs="?")
    c.add_argument("--contract", help="Analysis contract schema 2")
    c.add_argument("--save", help="Optional new .bq file for later queries or resume")
    c.add_argument(
        "--questions",
        help="Answer a JSON question array after analysis, with or without a checkpoint",
    )
    c.add_argument("--resume", help="Continue a trusted local .bq checkpoint")
    c.add_argument(
        "--steps",
        type=number,
        help="Cumulative per-path depth, maximum 1048576 (default 128)",
    )
    c.add_argument("--json", action="store_true")
    for key in (
        "states",
        "events",
        "variants",
        "checkpoint-mb",
        "replays",
        "seconds",
        "solver-ms",
        "addresses",
    ):
        c.add_argument(
            "--" + key,
            type=number,
            help="Set (on resume, only raise) the "
            + key
            + " limit (within supported caps)",
        )
    for name in ("report", "graph"):
        c = sub.add_parser(name, help="Read portable saved analysis " + name)
        c.add_argument("analysis")
        c.add_argument("--json", action="store_true")
        if name == "report":
            c.add_argument(
                "--check-inputs",
                action="store_true",
                help="Check saved input files; does not requalify historical results",
            )
            c.add_argument(
                "--check-resume",
                action="store_true",
                help="Check local checkpoint, input files and engine compatibility without restoring",
            )
        if name == "graph":
            c.add_argument(
                "--view", choices=("flow", "calls", "memory"), default="flow"
            )
            c.add_argument("--format", choices=("dot", "json"), default="dot")


def add_query_options(c):
    c.add_argument(
        "--page",
        type=int,
        help="Page of three matches for a single short trace query",
    )
    c.add_argument(
        "--analysis", help="Saved analysis; no binary or machine contract needed"
    )
    c.add_argument(
        "--kind",
        choices=("access", "last-write", "modified-code", "flow", "memory-effect"),
    )
    c.add_argument("--effect", choices=("copy", "fill"))
    c.add_argument(
        "--source", type=number, help="Copy source address; size comes from --range"
    )
    c.add_argument("--value", type=number, help="Fill byte value")
    c.add_argument("--access", choices=("read", "write", "both"))
    c.add_argument(
        "--range",
        metavar="ADDRESS:SIZE",
        help="Byte range for access, modified-code or memory-effect. For last-write, first find a read with access, then select its --site or --path and --event.",
    )
    c.add_argument(
        "--site",
        type=number,
        help="Read site for last-write or source instruction for flow",
    )
    c.add_argument("--to", type=number)
    c.add_argument("--event", help="Occurrence id, e.g. m3 or x2; requires --path")
    c.add_argument("--path", help="Retained path id, e.g. p0")
    c.add_argument("--entry", help="Named starting state")
    c.add_argument("--expect", choices=("possible", "never", "always"))
    c.add_argument("--within-steps", type=number)
    c.add_argument(
        "--questions",
        help="JSON array of questions; cannot combine with a single question",
    )


def trace_options(args):
    """Only explicitly supplied options belong to the saved trace query."""
    fields = (
        "kind",
        "access",
        "range",
        "site",
        "to",
        "event",
        "path",
        "entry",
        "expect",
        "within_steps",
        "effect",
        "source",
        "value",
    )
    return {k: getattr(args, k) for k in fields if getattr(args, k, None) is not None}


def run(args, bounded=False):
    from .execution_store import read_report

    if args.command == "analyze":
        questions = (
            read_questions(args.questions)
            if getattr(args, "questions", None) is not None
            else None
        )
        if args.resume:
            if args.binary or args.contract or args.save:
                raise Invalid(
                    "--resume cannot be combined with binary, --contract or --save"
                )
            filename = args.resume
            saved = read_report(filename)
            from .execution_store import validate_resume

            validate_resume(filename, saved)
            limits = saved["limits"]
        else:
            if not args.binary or not args.contract:
                missing = "binary" if not args.binary else "--contract"
                raise Invalid(
                    f"Missing {missing}. Use binquery analyze BINARY --contract FILE [--save run.bq]"
                )
            filename = args.save
            if filename is not None and Path(filename).exists():
                raise Invalid(
                    "Analysis already exists; use --resume or a new --save path"
                )
            from .execution_contract import load

            config = load(args.binary, args.contract)
            limits = config["limits"]
        caps = {
            "steps": 1048576,
            "states": 4096,
            "events": 1000000,
            "variants": 256,
            "checkpoint_mb": 1024,
            "replays": 256,
            "seconds": 300,
            "solver_ms": 60000,
            "addresses": 256,
        }
        overrides = {
            k: getattr(args, k, None)
            for k in caps
            if getattr(args, k, None) is not None
        }
        for key, value in overrides.items():
            minimum = limits[key] if args.resume else 1
            if not minimum <= value <= caps[key]:
                hint = " (nondecreasing on resume)" if args.resume else ""
                raise Invalid(
                    f"--{key.replace('_', '-')} {value} must be in {minimum}..{caps[key]}{hint}"
                )
        if args.resume and overrides.get("steps") == limits["steps"]:
            del overrides["steps"]
        limits.update(overrides)
        if (
            args.resume
            and saved["complete"]
            and all(not p["trace"] or "replay" in p for p in saved["paths"])
            and not overrides
            and args.steps in (None, limits["steps"])
        ):
            return answers(saved, questions) if questions else saved
        if not bounded:
            from .deadline import run_bounded

            # Execution observes its own deadline; leave one solver timeout
            # plus serialization time to retain its final frontier.
            return run_bounded(
                vars(args), limits["seconds"] + limits["solver_ms"] / 1000 + 15
            )
        from .execution import Execution
        from .execution_report import report
        from .execution_store import restore, save

        execution = restore(filename) if args.resume else Execution(config)
        execution.config["limits"].update(overrides)
        for engine in execution.engines:
            engine.spec["limits"].update(
                {k: v for k, v in overrides.items() if k in engine.spec["limits"]}
            )
        if filename is None:
            execution.run(args.steps)
            result = report(execution)
        else:
            if not args.resume:
                save(execution, filename, report(execution, replay=False))
            execution.run(
                args.steps,
                checkpoint=lambda e: save(e, filename, report(e, replay=False)),
            )
            result = save(execution, filename, report(execution))
        return answers(result, questions) if questions else result
    saved = read_report(args.analysis)
    if args.command == "report":
        from .execution_store import validate_inputs, validate_resume

        if args.check_resume:
            validate_resume(args.analysis, saved)
        elif args.check_inputs:
            validate_inputs(saved)
        return saved
    from .execution_queries import ask, graph

    if args.command == "graph":
        return graph(saved, args.view)
    if args.binary or args.contract:
        raise Invalid("--analysis cannot be combined with a binary or machine contract")
    q = trace_options(args)
    page = getattr(args, "page", None)
    if page is not None:
        if args.questions is not None or args.full or (args.json and not args.summary):
            raise Invalid("--page needs one trace question in text or --json --summary")
        if page < 1:
            raise Invalid("Page numbers start at 1")
    if args.questions is not None:
        if q:
            raise Invalid("--questions cannot be combined with a single question")
        return answers(saved, read_questions(args.questions))
    answer = ask(saved, q)
    if page and page > 1 and (page - 1) * 3 >= len(answer["matches"]):
        raise Invalid("Page outside the saved matches")
    return answer


def read_questions(filename):
    from .execution_queries import validate_question

    questions = json.loads(Path(filename).read_text())
    if not isinstance(questions, list) or not 1 <= len(questions) <= 256:
        raise Invalid("Questions file must contain 1..256 question objects")
    return [validate_question(q) for q in questions]


def answers(saved, questions):
    from .execution_queries import ask

    rows = [ask(saved, q) for q in questions]
    statuses = {a["status"] for a in rows}
    return {
        "operation": "trace-queries",
        "status": (
            "INCONCLUSIVE"
            if "INCONCLUSIVE" in statuses
            else "REFUTED"
            if "REFUTED" in statuses
            else "ESTABLISHED"
        ),
        "answers": rows,
    }
