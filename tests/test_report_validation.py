"""Malformed saved evidence must fail before reporting, graphing or querying."""

import copy
import json
import zipfile

import pytest
from test_execution import fixture

import binquery.execution_store as store
from binquery.execution_report import report
from binquery.execution_store import read_report
from binquery.model import Invalid


@pytest.fixture(scope="module")
def saved(tmp_path_factory):
    execution, _, _ = fixture(
        tmp_path_factory.mktemp("saved"),
        "c606000201a00002",
        memory=[{"address": 0x40200, "hex": "00"}],
    )
    result = report(execution.run())
    assert result["complete"]
    return result


def export(tmp_path, result):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(result))
    return path


@pytest.mark.parametrize(
    "field,value",
    [
        ("paths", []),
        ("paths", [{}]),
        ("entries", []),
        ("entries.0.identity.name", ""),
        ("paths.0.entry.name", "unknown"),
        ("paths.0.depth", True),
        ("paths.0.outcome", "pending"),
        ("paths.0.outcome", "unknown"),
        ("paths.0.outcome", "cycle"),
        ("paths.0.stop", 0),
        ("paths.0.inputs.ax", {}),
        ("paths.0.registers.ax", None),
        ("paths.0.trace", []),
        ("paths.0.trace.1.id", "x1"),
        ("paths.0.trace.0.target", 1),
        ("paths.0.trace.0.bytes", "zzz"),
        ("paths.0.trace.0.instruction", 7),
        ("paths.0.events.1.id", "m0"),
        ("paths.0.events.1.step", 0),
        ("paths.0.events.1.address", {}),
        ("paths.0.events.0.size", -1),
        ("paths.0.events.0.kind", "wrong"),
        ("paths.0.initial_accessed_bytes", [{}]),
        ("paths.0.input_memory", [{}]),
        ("paths.0.replay.matched", False),
        ("paths.0.smt2", None),
        ("replay_config.entries", []),
        ("limits.solver_ms", 0),
        ("complete", False),
        ("status", "INCONCLUSIVE"),
        ("execution_complete", False),
        ("replay_failed", True),
        ("metrics.pending_paths", 1),
        ("metrics.terminal_paths", 0),
        ("metrics.symbolic_steps", 0),
        ("metrics.elapsed_seconds", "three"),
        ("metrics.replay_failures", 1),
        ("issues", [{"path": "p0", "kind": "unsupported", "reason": "fault"}]),
    ],
)
def test_inconsistent_report(tmp_path, saved, field, value):
    # Mutate the exported copy. A Python report can have shared references.
    result = json.loads(json.dumps(saved))
    *keys, name = field.split(".")
    row = result
    for key in keys:
        row = row[int(key)] if key.isdigit() else row[key]
    row[name] = value
    path = export(tmp_path, result)
    with pytest.raises(Invalid):
        read_report(path)


@pytest.mark.parametrize("duplicate", ["paths", "entries"])
def test_archive_cannot_repeat_an_identity(tmp_path, saved, duplicate):
    result = copy.deepcopy(saved)
    result[duplicate].append(result[duplicate][0])
    if duplicate == "paths":
        result["metrics"]["terminal_paths"] += 1
    else:
        result["replay_config"]["entries"] *= 2
    archive = tmp_path / "run.bq"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("report.json", json.dumps(result))
    with pytest.raises(Invalid):
        read_report(archive)


@pytest.mark.parametrize(
    "code,options,outcome",
    [
        ("ebfe", {"stops": False}, "cycle"),
        ("f4", {}, "unsupported"),
        ("9090", {"limits": {"steps": 1}}, "pending"),
        ("90", {"stops": [{"address": 0x11000, "kind": "boundary"}]}, "stop"),
    ],
)
def test_nonstandard_terminal_and_pending_paths(tmp_path, code, options, outcome):
    execution, _, _ = fixture(tmp_path, code, **options)
    for result in (report(execution, replay=False), report(execution.run())):
        assert read_report(export(tmp_path, result)) == result
    assert result["paths"][0]["outcome"] == outcome


def test_early_schema_two_report_is_still_readable(tmp_path, saved):
    result = copy.deepcopy(saved)
    path = result["paths"][0]
    path.pop("initial_accessed_bytes")
    path.pop("unknown_flags")
    result["tool"] = {"version": "0.8.0"}
    assert read_report(export(tmp_path, result)) == result


def test_historical_replay_failure_is_retained(tmp_path, saved):
    # Resume retains replay results from paths that are no longer on the frontier.
    result = copy.deepcopy(saved)
    result.update(complete=False, replay_failed=True, status="INCONCLUSIVE")
    result["metrics"].update(replays=2, replay_failures=1)
    assert read_report(export(tmp_path, result)) == result


def test_check_resume_identifies_changed_implementation(tmp_path, monkeypatch):
    execution, _, _ = fixture(tmp_path, "90")
    archive = tmp_path / "run.bq"
    saved = {"binquery": "0.8.4", "implementation": "f9c95db27b2a" + "0" * 52}
    current = dict(saved, implementation="b9391600d183" + "0" * 52)
    monkeypatch.setattr(store, "versions", lambda: saved)
    store.save(execution.run(), archive, report(execution))
    monkeypatch.setattr(store, "versions", lambda: current)
    public = read_report(archive)
    with pytest.raises(Invalid, match="Checkpoint engine/tool versions differ") as exc:
        store.validate_resume(archive, public)
    message = str(exc.value)
    assert "portable report remains readable" in message
    assert "implementation f9c95db27b2a -> b9391600d183" in message
    assert "0.8.4" not in message and saved["implementation"] not in message


def test_versions_identify_changes_and_missing_packages(monkeypatch):
    saved = {"python": "3.12.0", "machine": "arm64", "previous": "1"}
    current = {"python": "3.13.1", "machine": "arm64", "new": "2"}
    monkeypatch.setattr(store, "versions", lambda: current)
    with pytest.raises(Invalid) as exc:
        store.validate_saved({"checkpoint_versions": saved})
    message = str(exc.value)
    assert "python 3.12.0 -> 3.13.1" in message
    assert "previous 1 -> missing" in message
    assert "new missing -> 2" in message
    assert "machine" not in message
