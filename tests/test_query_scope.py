"""Saved trace filters and matches must describe the question actually asked."""

import pytest
import z3
from test_execution import fixture

from binquery.execution_queries import ask, memory_effect, validate_question
from binquery.execution_report import report
from binquery.model import Invalid


@pytest.fixture
def record(tmp_path):
    # Store 1 at [RBX], then load it. m0 and m1 are the two accesses.
    execution, _, _ = fixture(
        tmp_path,
        "c603018a03",
        arch="AMD64",
        registers={"rbx": 0x600000},
        memory=[{"address": 0x600000, "size": 2, "symbolic": True}],
    )
    saved = report(execution.run())
    assert saved["complete"]
    return saved


@pytest.mark.parametrize(
    "question",
    [
        {"kind": "access", "access": "write", "range": "0x600000:1", "event": "x1"},
        {"kind": "last-write", "event": "x2"},
        {"kind": "last-write", "event": "m0"},
        {"kind": "modified-code", "range": "0x400000:3", "event": "m0"},
        {"kind": "flow", "to": 0x400003, "event": "m0"},
    ],
)
def test_incompatible_occurrence_cannot_establish_absence(record, question):
    with pytest.raises(Invalid, match="occurrence"):
        ask(record, dict(question, path="p0", expect="never"))


def test_valid_selectors_keep_memory_and_instruction_occurrences(record):
    access = ask(
        record,
        {
            "kind": "access",
            "access": "write",
            "range": "0x600000:1",
            "event": "m0",
            "path": "p0",
            "expect": "never",
        },
    )
    assert access["status"] == "REFUTED"
    assert [row["id"] for row in access["matches"]] == ["m0"]
    read = ask(record, {"kind": "last-write", "event": "m1", "path": "p0"})
    assert read["matches"][0]["bytes"][0]["writers"][0]["writer"] == "m0"
    flow = ask(record, {"kind": "flow", "to": 0x400003, "event": "x1", "path": "p0"})
    assert flow["status"] == "ESTABLISHED"
    assert [row["id"] for row in flow["matches"]] == ["x1"]


@pytest.mark.parametrize("selector", [{"entry": ""}, {"path": 0}, {"event": ""}])
def test_malformed_filter_cannot_silently_broaden_query(record, selector):
    with pytest.raises(Invalid):
        ask(record, {"kind": "flow", "site": 0x400000, **selector})


def test_range_object_cannot_silently_select_its_keys():
    with pytest.raises(Invalid, match="Range"):
        validate_question(
            {"kind": "access", "access": "read", "range": {"1": 7, "2": 8}}
        )


def test_fill_at_last_address_uses_unsigned_end():
    last = (1 << 64) - 1
    path = {
        "outcome": "stop",
        "stop": 3,
        "events": [{"kind": "write", "address": last, "size": 1, "value": 42}],
    }
    question = {"to": 3, "range": [last, 1], "effect": "fill", "value": 42}
    assert z3.is_true(z3.simplify(memory_effect(path, question)))


@pytest.mark.parametrize("value,expected", [(1, "ESTABLISHED"), (2, "REFUTED")])
def test_fill_matches_include_only_feasible_effects(record, value, expected):
    result = ask(
        record,
        {
            "kind": "memory-effect",
            "effect": "fill",
            "range": [0x600000, 1],
            "to": 0x400005,
            "value": value,
        },
    )
    assert result["status"] == expected
    assert bool(result["matches"]) == (value == 1)


def test_modified_code_write_must_overlap_selected_instruction_bytes(tmp_path):
    # Patch only the low immediate byte of MOV AX,1. No write touched the opcode.
    execution, _, _ = fixture(tmp_path, "2ec606071007b80100")
    saved = report(execution.run())
    assert saved["complete"]
    opcode = ask(saved, {"kind": "modified-code", "range": "0x11006:1"})
    assert opcode["status"] == "REFUTED"
    assert not opcode["matches"]
    immediate = ask(saved, {"kind": "modified-code", "range": "0x11007:1"})
    assert immediate["status"] == "ESTABLISHED"
    assert immediate["matches"][0]["changed_offsets"] == [1]


@pytest.mark.parametrize("smt", ["(assert false)", "(malformed", None])
def test_invalid_path_constraints_cannot_establish_absence(record, smt):
    record["paths"][0]["smt2"] = smt
    with pytest.raises(Invalid, match="constraints"):
        ask(record, {"kind": "flow", "site": 0x400000, "expect": "never"})
