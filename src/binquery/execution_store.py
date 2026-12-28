"""One atomic local checkpoint with separately readable portable JSON."""

from __future__ import annotations

import functools
import importlib.metadata
import io
import json
import math
import operator
import os
import pickle
import platform
import tempfile
import zipfile
import zlib
from pathlib import Path

from .model import Incomplete, Invalid, digest, validate_stop_segment

_NARY = {
    "__add__": operator.add,
    "__mul__": operator.mul,
    "__and__": operator.and_,
    "__or__": operator.or_,
    "__xor__": operator.xor,
    "And": operator.and_,
    "Or": operator.or_,
}


def _restore_nary(operation, args, annotations):
    result = functools.reduce(_NARY[operation], args)
    return result.annotate(*annotations) if annotations else result


class StatePickler(pickle.Pickler):
    def reducer_override(self, value):
        # Pinned clarirs' AST constructor restores only two operands of n-ary
        # arithmetic/Boolean nodes. Keep angr's serializer, repairing that
        # constructor call rather than inventing a symbolic checkpoint format.
        from angr import claripy

        if (
            isinstance(value, (claripy.BV, claripy.Bool))
            and value.op in _NARY
            and len(value.args) > 2
        ):
            return _restore_nary, (value.op, value.args, value.annotations)
        return NotImplemented


def versions():
    from . import __version__

    return {
        "binquery": __version__,
        "python": platform.python_version(),
        "machine": platform.machine(),
        **{
            p: importlib.metadata.version(p)
            for p in (
                "angr",
                "pypcode",
                "unicorn",
                "capstone",
                "archinfo",
                "networkx",
                "z3-solver",
            )
        },
        "implementation": digest(
            b"".join(p.read_bytes() for p in sorted(Path(__file__).parent.glob("*.py")))
        ),
    }


def _require(condition, field):
    if not condition:
        raise Invalid(f"Invalid analysis report: {field}")


def _fields(row, **fields):
    _require(isinstance(row, dict), "expected an object")
    for key, kind in fields.items():
        # JSON true and false must not pass as integer counts or addresses.
        _require(type(row.get(key)) is kind, key)


def _observation(value):
    if type(value) is int:
        return value >= 0
    return (
        isinstance(value, dict)
        and isinstance(value.get("symbol"), str)
        and bool(value["symbol"])
        and type(value.get("bits")) is int
        and value["bits"] > 0
    )


def _validate_path(path, spec):
    _fields(
        path,
        outcome=str,
        reason=str,
        depth=int,
        stop=int,
        inputs=dict,
        registers=dict,
        conditions=list,
        smt2=str,
        trace=list,
        events=list,
        io=list,
    )
    name = path["id"]
    trace = path["trace"]
    outcome = path["outcome"]
    _require(
        outcome in {"stop", "cycle", "pending", "unsupported", "incomplete"},
        f"{name} outcome",
    )
    _require(path["depth"] == len(trace) and path["stop"] >= 0, f"{name} depth or stop")
    _require(path["smt2"].strip(), f"{name} constraints")
    _require(
        path["inputs"] and path["inputs"].keys() == path["registers"].keys(),
        f"{name} registers",
    )
    for key in ("inputs", "registers"):
        _require(all(map(_observation, path[key].values())), f"{name} {key}")
    flags = path.get("unknown_flags", {})
    _require(isinstance(flags, dict), f"{name} unknown_flags")
    for origin in flags.values():
        _fields(origin, step=int, flag=str)
    if outcome == "cycle":
        _fields(path, cycle_start=int)
        _require(0 <= path["cycle_start"] < len(trace), f"{name} cycle_start")
    else:
        _require("cycle_start" not in path, f"{name} unexpected cycle_start")

    # IDs are local to each path. The trace numbers instructions from one,
    # while the ordered memory log numbers its own occurrences from zero.
    pc = spec["entry"] if spec else None
    for step, row in enumerate(trace, 1):
        _fields(
            row,
            step=int,
            instruction=int,
            target=int,
            kind=str,
            bytes=str,
            initial_bytes=str,
            mnemonic=str,
            before=dict,
            after=dict,
        )
        _require(
            row.get("id") == f"x{step}" and row["step"] == step,
            f"{name} instruction {step}",
        )
        _require(pc is None or pc == row["instruction"], f"{name} x{step} address")
        pc = row["target"]
        try:
            code = bytes.fromhex(row["bytes"])
            initial = bytes.fromhex(row["initial_bytes"])
        except ValueError as exc:
            raise Invalid(f"Invalid analysis report: {name} x{step} bytes") from exc
        _require(code and len(initial) <= len(code), f"{name} x{step} bytes")
    _require(pc is None or pc == path["stop"], f"{name} stop address")
    if outcome == "cycle":
        _require(
            path["stop"] == trace[path["cycle_start"]]["instruction"],
            f"{name} cycle target",
        )
    if spec and outcome == "stop":
        stops = [s for s in spec["stops"] if s.get("address") == path["stop"]]
        _require(
            len(stops) == 1 and stops[0].get("kind") == path["reason"],
            f"{name} undeclared stop",
        )
        if "segment" in stops[0]:
            segment = stops[0]["segment"]
            cs = path["registers"].get("cs")
            reached = (
                trace[-1].get("target_segment")
                if trace
                else spec["registers"].get("cs")
            )
            _require(
                type(cs) is int and type(reached) is int and cs == reached == segment,
                f"{name} stop CS",
            )
    for key in ("events", "io"):
        previous = 1
        for n, row in enumerate(path[key]):
            _fields(row, step=int, instruction=int, kind=str, size=int)
            step = row["step"]
            _require(
                previous <= step <= len(trace)
                and row["instruction"] == trace[step - 1]["instruction"],
                f"{name} {key} step",
            )
            previous = step
            _require(
                row["size"] > 0 and _observation(row.get("value")),
                f"{name} {key} value",
            )
            if key == "events":
                _require(
                    row.get("id") == f"m{n}"
                    and row["kind"] in {"read", "write"}
                    and _observation(row.get("address")),
                    f"{name} memory event {n}",
                )
            else:
                _fields(row, port=int)
                _require(
                    row["kind"] in {"port-in", "port-out"}, f"{name} port event {n}"
                )
    # Earlier schema 2 exports do not include the initial byte observations.
    for key in ("initial_accessed_bytes", "input_memory", "final_written_bytes"):
        rows = path.get(key, [])
        _require(isinstance(rows, list), f"{name} {key}")
        for row in rows:
            _fields(row, address=int)
            _require(_observation(row.get("value")), f"{name} {key} value")
            if key == "input_memory":
                _fields(row, size=int)
                _require(1 <= row["size"] <= 256, f"{name} input_memory size")


def _validate_entries(public):
    entries, specs = {}, {}
    for entry in public["entries"]:
        _fields(entry, identity=dict, mappings=list)
        identity = entry["identity"]
        _fields(identity, name=str)
        _require(
            identity["name"] and identity["name"] not in entries,
            "empty or duplicate entry name",
        )
        entries[identity["name"]] = identity
    config = public["replay_config"]
    if config:
        _fields(
            config, entries=list, inputs=dict, binary=str, ports=list, interrupts=list
        )
        _require(
            config["inputs"] == public["inputs"]
            and config.get("limits") == public["limits"],
            "replay inputs or limits",
        )
        _require(len(config["entries"]) == len(entries), "replay entries")
        for original, saved in zip(config["entries"], public["entries"]):
            _fields(original, spec=dict)
            spec = original["spec"]
            _fields(
                spec,
                entry=int,
                code=list,
                registers=dict,
                flags=int,
                stops=list,
                limits=dict,
            )
            for stop in spec["stops"]:
                _fields(stop, address=int, kind=str)
                validate_stop_segment(stop, spec.get("architecture"))
            specs[saved["identity"]["name"]] = spec
            _require(
                original.get("identity") == saved["identity"]
                and original.get("mappings") == saved["mappings"]
                and original["spec"].get("architecture") == public["architecture"],
                "replay entry",
            )

    return entries, specs


def validate_report(public):
    """Check portable evidence without running a solver or opening any inputs."""
    _fields(
        public,
        schema=int,
        inputs=dict,
        entries=list,
        paths=list,
        limits=dict,
        metrics=dict,
        issues=list,
        replay_config=dict,
        complete=bool,
        execution_complete=bool,
        replay_failed=bool,
        architecture=str,
    )
    _require(
        public["schema"] == 2 and public.get("operation") == "analysis",
        "expected a schema 2 analysis report",
    )
    paths = public["paths"]
    _require(paths and public["entries"], "empty paths or entries")
    _require("claims" not in public, "analysis cannot contain machine claims")
    entries, specs = _validate_entries(public)
    limits = public["limits"]
    for key in (
        "steps",
        "states",
        "solver_ms",
        "seconds",
        "replays",
        "events",
        "variants",
        "checkpoint_mb",
        "addresses",
    ):
        _require(type(limits.get(key)) is int and limits[key] > 0, f"limits.{key}")
    metrics = public["metrics"]
    for key in (
        "pending_paths",
        "terminal_paths",
        "symbolic_steps",
        "solver_calls",
        "invocations",
        "replays",
        "replay_failures",
    ):
        _require(type(metrics.get(key)) is int and metrics[key] >= 0, key)
    elapsed = metrics.get("elapsed_seconds")
    _require(
        type(elapsed) in (int, float) and 0 <= elapsed < math.inf,
        "elapsed_seconds",
    )
    ids, represented, issues = set(), set(), []
    pending = 0
    for path in paths:
        _fields(path, entry=dict, id=str)
        name = path["id"]
        _require(name and name not in ids, "empty or duplicate path ID")
        ids.add(name)
        entry = path["entry"].get("name")
        _require(
            isinstance(entry, str) and entries.get(entry) == path["entry"],
            f"{name} entry",
        )
        _validate_path(path, specs.get(entry))
        represented.add(entry)
        _require(
            path["depth"] <= metrics["symbolic_steps"],
            f"{name} depth exceeds symbolic_steps",
        )
        if path["outcome"] not in {"stop", "cycle"}:
            issues.append(
                {"path": name, "kind": path["outcome"], "reason": path["reason"]}
            )
        pending += path["outcome"] == "pending"
        if "replay" in path:
            replay = path["replay"]
            _require(isinstance(replay, dict), f"{name} replay")
            if replay.get("status") == "not-run":
                _require("matched" not in replay, f"{name} replay result")
            else:
                _fields(replay, matched=bool)
                _require(
                    metrics["replays"]
                    and (replay["matched"] or public["replay_failed"]),
                    f"{name} replay result",
                )

    _require(represented == entries.keys(), "missing entry paths")
    _require(
        metrics["pending_paths"] == pending
        and metrics["terminal_paths"] == len(paths) - pending,
        "path counts",
    )
    _require(public["issues"] == issues, "issues do not match unfinished paths")
    # Replay counts include previous checkpoints, even if their paths have
    # advanced. A failure there still rules out a complete analysis.
    failures = metrics["replay_failures"]
    _require(
        failures <= metrics["replays"] and public["replay_failed"] == bool(failures),
        "replay counts",
    )
    complete = not issues and not failures
    _require(public["execution_complete"] == (not issues), "execution_complete")
    _require(
        public["complete"] == complete
        and public.get("status") == ("COMPLETE" if complete else "INCONCLUSIVE"),
        "inconsistent completion status",
    )


def read_report(path):
    """Read evidence without deserializing engine states, from JSON or .bq."""
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                if z.getinfo("report.json").file_size > 1024**3:
                    raise Invalid("Report exceeds supported size")
                raw = z.read("report.json")
        else:
            if Path(path).stat().st_size > 1024**3:
                raise Invalid("Report exceeds supported size")
            raw = Path(path).read_bytes()
        public = json.loads(raw)
        validate_report(public)
        return public
    except Invalid:
        raise
    except (
        zipfile.BadZipFile,
        zlib.error,
        KeyError,
        TypeError,
        ValueError,
        OSError,
        RuntimeError,
        OverflowError,
    ) as exc:
        raise Invalid(f"Invalid analysis report: {exc}") from exc


def save(execution, path, result):
    path = Path(path).resolve()
    cap = execution.config["limits"]["checkpoint_mb"] * 1024**2

    def clean(rows):
        output = []
        for index, state, *rest in rows:
            s = state.copy()
            s.scratch.irsb = None  # native pypcode instructions are not serializable
            output.append((index, s, *rest))
        return output

    payload = {
        "format": 1,
        "versions": versions(),
        "config": execution.config,
        "pending": clean(execution.pending),
        "finished": clean(execution.finished),
        **{
            k: getattr(execution, k)
            for k in ("elapsed", "steps", "solver_calls", "invocations", "replays")
        },
    }
    stream = io.BytesIO()
    StatePickler(stream, protocol=pickle.HIGHEST_PROTOCOL).dump(payload)
    checkpoint = stream.getvalue()
    if len(checkpoint) > cap:
        raise Incomplete("Checkpoint size limit; previous saved analysis is unchanged")
    result["checkpoint_versions"] = payload["versions"]
    result["metrics"]["checkpoint_bytes"] = len(checkpoint)
    result["checkpoint_trust"] = (
        "Resume only locally created trusted files; report/query/graph never deserialize machine states"
    )
    raw_report = json.dumps(result, indent=2).encode()
    if len(checkpoint) + len(raw_report) > cap:
        raise Incomplete(
            "Checkpoint/report size limit; previous saved analysis is unchanged"
        )
    fd, temp = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w+b") as f:
            with zipfile.ZipFile(f, "w", compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr("report.json", raw_report)
                z.writestr("checkpoint.pickle", checkpoint)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return result


def validate_saved(public):
    saved = public.get("checkpoint_versions")
    current = versions()
    if saved != current:
        changes = []
        if isinstance(saved, dict):
            for key in sorted(saved.keys() | current.keys()):
                old, new = saved.get(key, "missing"), current.get(key, "missing")
                if old == new:
                    continue
                if key == "implementation" and str(old)[:12] != str(new)[:12]:
                    old, new = str(old)[:12], str(new)[:12]
                changes.append(f"{key} {old} -> {new}")
        else:
            changes.append("missing checkpoint_versions")
        raise Invalid(
            "Checkpoint engine/tool versions differ; portable report remains readable"
            f" (saved -> current: {', '.join(changes)})"
        )
    validate_inputs(public)


def validate_inputs(public):
    """File identity is independent of engine compatibility or requalification."""
    for file, expected in public["inputs"].items():
        try:
            unchanged = digest(Path(file).read_bytes()) == expected
        except (OSError, TypeError) as exc:
            raise Invalid(f"Analysis input unavailable: {file}") from exc
        if not unchanged:
            raise Invalid(
                f"Checkpoint input changed: {file}; portable report remains readable"
            )


def validate_resume(path, public):
    if not zipfile.is_zipfile(path):
        raise Invalid(
            "Resume requires a local .bq checkpoint, not a portable JSON report"
        )
    with zipfile.ZipFile(path) as z:
        if "checkpoint.pickle" not in z.namelist():
            raise Invalid("Analysis has no machine checkpoint to resume")
    validate_saved(public)


def restore(path):
    public = read_report(path)
    validate_resume(path, public)
    with zipfile.ZipFile(path) as z:
        if z.getinfo("checkpoint.pickle").file_size > 1024**3:
            raise Invalid("Checkpoint exceeds supported size")
        payload = pickle.loads(z.read("checkpoint.pickle"))
    if (
        payload.get("format") != 1
        or payload.get("versions") != versions()
        or payload["config"]["inputs"] != public["inputs"]
    ):
        raise Invalid("Incompatible checkpoint")
    from .execution import Execution

    execution = Execution(payload["config"])
    for name in (
        "pending",
        "finished",
        "elapsed",
        "steps",
        "solver_calls",
        "invocations",
        "replays",
    ):
        setattr(execution, name, payload[name])
    for index, state, *_ in [*execution.pending, *execution.finished]:
        execution.engines[index].install_hooks(state)
    return execution
