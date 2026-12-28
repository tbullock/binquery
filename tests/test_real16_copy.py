"""Real-mode saved string copies advance by one byte or word per step."""

import pytest
from test_execution import fixture

from binquery.execution_replay import replay_witness
from binquery.execution_report import report
from binquery.execution_store import restore, save


def run_copy(execution):
    result = report(execution.run())
    assert result["complete"], result["issues"]
    (path,) = result["paths"]
    assert path["replay"]["matched"]
    return path


def test_word_copy_and_odd_byte_tail_after_resume(tmp_path):
    # SHR moves the odd bit into CF. REP MOVSW must preserve it for JAE.
    execution, _, _ = fixture(
        tmp_path,
        "d1e9f3a57301a4",
        registers={"cx": 5},
        memory=[
            {"address": 0x40000, "hex": "6162636400"},
            {"address": 0xA0000, "hex": "ff" * 5},
        ],
        limits={"steps": 2},
    )
    checkpoint = tmp_path / "copy.bq"
    partial = report(execution.run())
    path = partial["paths"][0]
    assert path["outcome"] == "pending" and path["stop"] == 0x11002
    assert path["registers"]["cx"] == 1 and path["replay"]["matched"]
    assert [e["value"] for e in path["events"]] == [0x6261, 0x6261]
    save(execution, checkpoint, partial)
    resumed = restore(checkpoint)
    resumed.run(5)
    path = run_copy(resumed)
    assert [r["target"] for r in path["trace"]] == [
        0x11002,
        0x11002,
        0x11004,
        0x11006,
        0x11007,
    ]
    assert [r["kind"] for r in path["trace"][1:3]] == ["branch", "branch"]
    assert path["trace"][-1]["kind"] == "fallthrough"
    assert path["registers"]["si"] == path["registers"]["di"] == 5
    assert path["registers"]["cx"] == 0
    assert bytes(e["value"] for e in path["final_written_bytes"]) == b"abcd\0"
    assert [(e["step"], e["address"], e["size"]) for e in path["events"]] == [
        (2, 0x40000, 2),
        (2, 0xA0000, 2),
        (3, 0x40002, 2),
        (3, 0xA0002, 2),
        (5, 0x40004, 1),
        (5, 0xA0004, 1),
    ]
    witness = path["witness"]
    witness["expected"]["events"][-1]["value"] = 0xFF
    assert not replay_witness(resumed.engines[0], witness)["matched"]


@pytest.mark.parametrize("opcode,width", [("f3a4", 1), ("f3a5", 2)])
@pytest.mark.parametrize("backward", [False, True])
def test_direction_and_offset_wrap(tmp_path, opcode, width, backward):
    end = 0x10000 - width
    first, second = (0, end) if backward else (end, 0)
    execution, _, _ = fixture(
        tmp_path,
        ("fd" if backward else "fc") + opcode,
        registers={"cx": 2, "si": first, "di": first},
        memory=[
            {"address": 0x40000 + first, "hex": "11" * width},
            {"address": 0x40000 + second, "hex": "22" * width},
            {"address": 0xA0000 + first, "hex": "00" * width},
            {"address": 0xA0000 + second, "hex": "00" * width},
        ],
    )
    path = run_copy(execution)
    assert [e["address"] for e in path["events"]] == [
        0x40000 + first,
        0xA0000 + first,
        0x40000 + second,
        0xA0000 + second,
    ]
    assert (
        path["registers"]["si"]
        == path["registers"]["di"]
        == (end - width if backward else width)
    )
    assert path["registers"]["cx"] == 0
    for step in path["trace"][1:]:
        assert step["before_flags"] == step["after_flags"]


@pytest.mark.parametrize("opcode", ["f3a4", "f3a5"])
def test_zero_count_skips_unmapped_memory(tmp_path, opcode):
    execution, _, _ = fixture(
        tmp_path, opcode, registers={"cx": 0, "si": 0xFFFF, "di": 0xFFFF}
    )
    path = run_copy(execution)
    assert not path["events"]
    (step,) = path["trace"]
    assert step["before"] == step["after"]
    assert step["before_flags"] == step["after_flags"]


@pytest.mark.parametrize(
    "opcode,di,expected",
    [("f3a4", 1, "11111144"), ("f3a5", 2, "112211221122"), ("f3a5", 1, "111122224466")],
)
def test_overlapping_copies_observe_prior_write(tmp_path, opcode, di, expected):
    initial = "112233445566"[: len(expected)]
    execution, _, _ = fixture(
        tmp_path,
        opcode,
        registers={"es": 0x4000, "cx": 2, "di": di},
        memory=[{"address": 0x40000, "hex": initial}],
    )
    path = run_copy(execution)
    assert [e["kind"] for e in path["events"]] == ["read", "write", "read", "write"]
    state = execution.finished[0][1]
    data = state.memory.load(
        0x40000, len(initial) // 2, inspect=False, disable_actions=True
    )
    assert state.solver.eval(data) == int(expected, 16)


def test_unprefixed_tail_keeps_nonzero_count(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        "a4",
        registers={"cx": 500},
        memory=[{"address": 0x40000, "hex": "81"}, {"address": 0xA0000, "hex": "00"}],
    )
    path = run_copy(execution)
    assert path["registers"]["cx"] == 500
    assert path["events"][-1]["value"] == 0x81


def test_symbolic_count_and_source(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        "f3a4",
        registers={"cx": {"symbolic": True, "max": 2}},
        memory=[
            {"address": 0x40000, "size": 2, "symbolic": True},
            {"address": 0xA0000, "hex": "0000"},
        ],
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    assert all(p["replay"]["matched"] for p in result["paths"])
    assert sorted(len(p["events"]) for p in result["paths"]) == [0, 2, 4]
    for _, state, _, _ in execution.finished:
        count = state.solver.eval(execution.engines[0].input_regs["cx"])
        assert len(state.globals["events"]) == count * 2
        for index in range(count):
            src = state.memory.load(0x40000 + index, 1, inspect=False)
            dst = state.memory.load(0xA0000 + index, 1, inspect=False)
            assert not state.solver.satisfiable(extra_constraints=[src != dst])


@pytest.mark.parametrize("permission", ["r", "rw"])
def test_copy_respects_destination_mapping_and_rolls_back_step(tmp_path, permission):
    execution, _, _ = fixture(
        tmp_path,
        "f3a4",
        registers={"cx": 2},
        memory=[
            {"address": 0x40000, "hex": "1122"},
            {"address": 0xA0000, "permissions": permission, "hex": "00"},
        ],
    )
    result = report(execution.run())
    path = result["paths"][0]
    completed = int(permission == "rw")
    assert path["outcome"] == "unsupported"
    assert "write permission" in path["reason"]
    assert path["registers"]["cx"] == 2 - completed
    assert len(path["events"]) == 2 * completed


@pytest.mark.parametrize("reg", ["si", "di"])
def test_reject_word_access_straddling_segment_limit(tmp_path, reg):
    execution, _, _ = fixture(tmp_path, "f3a5", registers={"cx": 1, reg: 0xFFFF})
    path = report(execution.run())["paths"][0]
    assert path["outcome"] == "unsupported" and "segment limit" in path["reason"]
    assert not path["events"]


@pytest.mark.parametrize(
    "opcode", ["a5", "f2a4", "f2a5", "f3f3a4", "66f3a5", "67f3a4", "2ef3a5"]
)
def test_reject_other_copy_encodings(tmp_path, opcode):
    execution, _, _ = fixture(tmp_path, opcode)
    path = report(execution.run())["paths"][0]
    assert path["outcome"] == "unsupported" and not path["events"]


def test_repeat_cannot_change_its_own_instruction_mid_copy(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        "f3a4",
        registers={"cx": 2, "es": 0x1000, "di": 0x1000},
        memory=[{"address": 0x40000, "hex": "9090"}],
    )
    path = report(execution.run())["paths"][0]
    assert path["outcome"] == "unsupported"
    assert "overwrite its own instruction" in path["reason"]
    assert not path["events"]
