"""External real-mode stops must agree on both physical address and CS."""

import copy
import json

import pytest
from angr import claripy
from test_binquery import fixture
from test_execution import fixture as base_fixture

from binquery.discovery import contract_schema
from binquery.engine import Analysis
from binquery.execution import Execution
from binquery.execution_contract import load
from binquery.execution_report import report
from binquery.execution_schema import schema
from binquery.execution_store import read_report, restore, save, validate_report
from binquery.model import Invalid, Unsupported
from binquery.replay import replay


def saved_fixture(tmp_path, code, *, stops, **options):
    _, binary, path = base_fixture(tmp_path, code, stops=False, **options)
    contract = json.loads(path.read_text())
    contract["stops"] = stops
    path.write_text(json.dumps(contract))
    return Execution(load(binary, path)), binary, path


def external_stop(segment="0x2100"):
    return {"address": "0x22234", "kind": "return", "segment": segment}


def return_frame():
    return [{"address": 0x78000, "hex": "34120021"}]


@pytest.mark.parametrize("opcode,sp", [("cb", 0x8004), ("ca0600", 0x800A)])
def test_ordinary_far_return_stops_before_unmapped_caller(tmp_path, opcode, sp):
    binary, _, spec = fixture(
        tmp_path, opcode, stops=[external_stop()], memory=return_frame()
    )
    machine = Analysis(binary, spec).explore()
    assert not machine.issues and len(machine.leaves) == 1
    assert set(machine.instructions) == {0x11000}
    assert 0x22234 not in machine.initial.globals["initialized"]
    witness = machine.witness(machine.leaves[0])
    native = replay(machine, witness)
    assert native["matched"], native["errors"]
    assert native["stop"] == [0x22234] and native["registers"]["cs"] == 0x2100
    assert native["registers"]["sp"] == sp
    assert native["return_frame_snapshots"] == [1]
    assert [e["address"] for e in native["events"]] == [0x78000, 0x78002]
    # Same physical address, different required CS. Even an otherwise valid
    # recorded witness must fail when replayed under the wrong contract.
    alias = copy.deepcopy(spec)
    alias["stops"][0]["segment"] = 0x2101
    other = Analysis(binary, alias)
    rejected = replay(other, witness)
    assert not rejected["matched"] and "CS=0x2101" in rejected["errors"][0]


def test_saved_far_return_resumes_and_round_trips(tmp_path):
    execution, _, _ = saved_fixture(
        tmp_path,
        "90cb",
        stops=[external_stop()],
        memory=return_frame(),
        limits={"steps": 1},
    )
    assert not execution.engines[0].permitted(0x22234, 1, "x")
    checkpoint = tmp_path / "return.bq"
    save(execution, checkpoint, report(execution.run()))
    resumed = restore(checkpoint).run(2)
    result = report(resumed)
    assert result["complete"], result["issues"]
    path = result["paths"][0]
    assert path["replay"]["matched"] and path["replay"]["return_frame_snapshots"] == [2]
    assert path["stop"] == 0x22234 and path["registers"]["cs"] == 0x2100
    assert path["trace"][-1]["target_offset"] == 0x1234
    save(resumed, checkpoint, result)
    saved = read_report(checkpoint)
    portable = tmp_path / "saved.json"
    portable.write_text(json.dumps(saved))
    assert read_report(portable) == saved
    for key in ("registers", "trace", "spec"):
        bad = copy.deepcopy(saved)
        if key == "registers":
            bad["paths"][0]["registers"]["cs"] = 0x2101
        elif key == "trace":
            bad["paths"][0]["trace"][-1]["target_segment"] = 0x2101
        else:
            bad["replay_config"]["entries"][0]["spec"]["stops"][0]["segment"] = 0x2101
        with pytest.raises(Invalid, match="stop CS"):
            validate_report(bad)


def test_physical_alias_does_not_count_as_declared_cs(tmp_path):
    options = {"stops": [external_stop(0x2101)], "memory": return_frame()}
    binary, _, spec = fixture(tmp_path, "cb", **options)
    machine = Analysis(binary, spec).explore()
    assert not machine.leaves and "CS=0x2101" in machine.issues[0]["reason"]
    assert "reached CS=0x2100" in machine.issues[0]["reason"]
    execution, _, _ = saved_fixture(tmp_path, "cb", **options)
    result = report(execution.run())
    assert not result["complete"]
    assert result["paths"][0]["outcome"] == "unsupported"
    assert "CS=0x2101" in result["paths"][0]["reason"]


def test_ambiguous_cs_is_never_constrained_to_force_a_match(tmp_path):
    binary, _, spec = fixture(tmp_path, "cb", stops=[external_stop()])
    machine = Analysis(binary, spec)
    state = machine.initial.copy()
    state.regs.ip = 0x22234
    selector = claripy.BVS("caller_cs", 16)
    state.regs.cs = selector
    state.add_constraints(claripy.Or(selector == 0x2100, selector == 0x2101))
    with pytest.raises(Unsupported, match="ambiguous"):
        machine.check_stop(state, 0x22234)
    assert set(state.solver.eval_upto(selector, 2)) == {0x2100, 0x2101}


@pytest.mark.parametrize("segment,offset", [(0, 0), (0xFFFF, 0xFFFF)])
def test_external_stop_address_extremes(tmp_path, segment, offset):
    stop = {"address": (segment << 4) + offset, "kind": "return", "segment": segment}
    frame = offset.to_bytes(2, "little") + segment.to_bytes(2, "little")
    binary, _, spec = fixture(
        tmp_path, "cb", stops=[stop], memory=[{"address": 0x78000, "hex": frame.hex()}]
    )
    machine = Analysis(binary, spec).explore()
    assert not machine.issues and len(machine.leaves) == 1
    native = replay(machine, machine.witness(machine.leaves[0]))
    assert native["matched"], native["errors"]


@pytest.mark.parametrize("segment", [-1, 65536, True, 0x2224, 0x1223, None])
def test_segment_and_offset_must_fit(tmp_path, segment):
    with pytest.raises(Invalid):
        fixture(tmp_path, "cb", stops=[external_stop(segment)])
    with pytest.raises(Invalid):
        saved_fixture(tmp_path, "cb", stops=[external_stop(segment)])


def test_external_stop_does_not_open_a_second_segment(tmp_path):
    stops = [external_stop(), {"address": 0x22235, "kind": "boundary"}]
    binary, _, spec = fixture(tmp_path, "cb", stops=stops)
    with pytest.raises(Unsupported, match="stop 0x22235"):
        Analysis(binary, spec)
    with pytest.raises(Unsupported, match="stop 0x22235"):
        saved_fixture(tmp_path, "cb", stops=stops)
    # Jump beside a valid stop. Its caller bytes have never been supplied.
    execution, _, _ = saved_fixture(tmp_path, "ea35120021", stops=[external_stop()])
    result = report(execution.run())
    assert not result["complete"]
    assert "leaves supplied code at 0x22235" in result["paths"][0]["reason"]


def test_no_implicit_stop_aliases_or_amd64_segment(tmp_path):
    with pytest.raises(Invalid, match="Duplicate stop"):
        fixture(tmp_path, "cb", stops=[external_stop(), external_stop(0x2101)])
    with pytest.raises(Invalid, match="only valid in real mode"):
        fixture(tmp_path, "90", arch="AMD64", stops=[external_stop()])
    with pytest.raises(Invalid, match="only valid in real mode"):
        saved_fixture(tmp_path, "90", arch="AMD64", stops=[external_stop()])


def test_schema_declares_optional_stop_segment():
    for published in (contract_schema(), schema()):
        stop = published["properties"]["stops"]["items"]
        assert "segment" not in stop["required"]
        assert stop["properties"]["segment"]["maximum"] == 0xFFFF
