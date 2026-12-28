"""One saved real-mode step per REPNE SCASB comparison."""

import capstone
import pytest
from test_execution import fixture

from binquery.execution_replay import replay_witness
from binquery.execution_report import report
from binquery.execution_store import restore, save
from binquery.isa import qualify
from binquery.model import Unsupported


def test_scan_resume_on_next_byte(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        "f2ae",
        registers={"di": 0x200, "cx": 2},
        memory=[{"address": 0xA0200, "hex": "0100"}],
        limits={"steps": 1},
    )
    checkpoint = tmp_path / "scan.bq"
    paused = report(execution.run())
    assert not paused["complete"]
    partial = paused["paths"][0]
    assert partial["outcome"] == "pending" and partial["stop"] == 0x11000
    assert partial["registers"]["cx"] == 1 and partial["registers"]["di"] == 0x201
    assert partial["replay"]["matched"]
    save(execution, checkpoint, paused)
    result = report(restore(checkpoint).run(2))
    assert result["complete"], result["issues"]
    path = result["paths"][0]
    assert path["replay"]["matched"]
    assert path["registers"]["cx"] == 0 and path["registers"]["di"] == 0x202
    assert all(row["kind"] == "branch" for row in path["trace"])
    assert [row["target"] for row in path["trace"]] == [0x11000, 0x11002]
    assert [row["after_flags"]["zf"] for row in path["trace"]] == [0, 1]
    assert [
        (row["step"], row["kind"], row["address"], row["size"], row["value"])
        for row in path["events"]
    ] == [(1, "read", 0xA0200, 1, 1), (2, "read", 0xA0201, 1, 0)]


@pytest.mark.parametrize(
    "ax,byte,cx,remaining,flags",
    [
        (0xA580, "80", 3, 2, (0, 1, 0, 1, 0, 0)),  # early match
        (0x1280, "01", 1, 0, (0, 0, 1, 0, 0, 1)),  # signed overflow
        (0x0000, "01", 1, 0, (1, 1, 1, 0, 1, 0)),  # borrow
    ],
)
def test_scan_flags_and_termination(tmp_path, ax, byte, cx, remaining, flags):
    execution, _, _ = fixture(
        tmp_path,
        "f2ae90",
        registers={"ax": ax, "cx": cx},
        memory=[{"address": 0xA0000, "hex": byte}],
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    path = result["paths"][0]
    assert path["replay"]["matched"] and len(path["events"]) == 1
    assert path["registers"]["cx"] == remaining and path["registers"]["ax"] == ax
    scan, following = path["trace"]
    assert following["instruction"] == 0x11002
    assert (
        tuple(scan["after_flags"][n] for n in ["cf", "pf", "af", "zf", "sf", "of"])
        == flags
    )

    # Replay must check the actual exit target, even on count exhaustion.
    witness = path["witness"]
    witness["trace"][0]["target"] = 0x11000
    assert not replay_witness(execution.engines[0], witness)["matched"]


def test_scan_backward_wraps_di(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        "fdf2ae",  # STD, REPNE SCASB
        registers={"cx": 3},
        memory=[{"address": 0xA0000, "hex": "01"}, {"address": 0xAFFFF, "hex": "00"}],
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    path = result["paths"][0]
    assert path["replay"]["matched"]
    assert [event["address"] for event in path["events"]] == [0xA0000, 0xAFFFF]
    assert path["registers"]["di"] == 0xFFFE and path["registers"]["cx"] == 1
    assert path["trace"][-1]["after_flags"]["df"] == 1


@pytest.mark.parametrize("count", [0, 1])
def test_scan_overwrites_undefined_af_only_if_it_reads(tmp_path, count):
    execution, _, _ = fixture(
        tmp_path,
        "31c0f2ae9c",  # XOR AX,AX leaves AF undefined. PUSHF observes AF.
        registers={"cx": count},
        memory=[{"address": 0x77FFE, "hex": "0000"}]
        + ([{"address": 0xA0000, "hex": "01"}] if count else []),
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    path = result["paths"][0]
    assert path["replay"]["matched"]
    scan = path["trace"][1]
    assert "af" not in scan["before_flags"]
    if count:
        assert scan["after_flags"]["af"] == 1
        assert not path["unknown_flags"]
    else:
        assert scan["before"] == scan["after"]
        assert scan["before_flags"] == scan["after_flags"]
        assert path["unknown_flags"]
        assert [event["kind"] for event in path["events"]] == ["write"]


def test_scan_symbolic_count_and_match(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        "f2ae",
        registers={"cx": {"symbolic": True, "max": 2}, "ax": {"symbolic": True}},
        memory=[{"address": 0xA0000, "hex": "0100"}],
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    assert all(path["replay"]["matched"] for path in result["paths"])
    inputs = execution.engines[0].input_regs
    cx, al = inputs["cx"], inputs["ax"][7:0]
    for count, value, reads in [(0, 1, 0), (1, 0, 1), (2, 1, 1), (2, 0, 2), (2, 2, 2)]:
        matching = [
            state
            for _, state, _, _ in execution.finished
            if state.solver.satisfiable(extra_constraints=[cx == count, al == value])
        ]
        assert len(matching) == 1 and len(matching[0].globals["events"]) == reads


def test_scan_rejects_undefined_input(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        "31c09c58f2ae",  # Save undefined AF, pop it into AL, then compare.
        registers={"cx": 1},
        memory=[{"address": 0x77FFE, "hex": "0000"}, {"address": 0xA0000, "hex": "00"}],
    )
    result = report(execution.run())
    assert not result["complete"]
    assert "Undefined" in result["paths"][0]["reason"]
    assert result["paths"][0]["stop"] == 0x11004


def test_scan_cannot_skip_unmapped_byte(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        "f2ae",
        registers={"cx": 2},
        memory=[{"address": 0xA0000, "hex": "01"}],
    )
    result = report(execution.run())
    path = result["paths"][0]
    assert not result["complete"] and path["outcome"] == "unsupported"
    assert path["registers"]["cx"] == 1 and len(path["events"]) == 1


@pytest.mark.parametrize(
    "raw", ["ae", "f3ae", "f2af", "f2a6", "f2f2ae", "67f2ae", "26f2ae"]
)
def test_saved_scan_rejects_other_encodings(tmp_path, raw):
    execution, _, _ = fixture(tmp_path, raw)
    path = report(execution.run())["paths"][0]
    assert path["outcome"] == "unsupported" and not path["trace"]


def test_scan_stays_out_of_ordinary_and_amd64_queries(tmp_path):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    decoder.detail = True
    ins = next(decoder.disasm(bytes.fromhex("f2ae"), 0x11000))
    with pytest.raises(Unsupported):
        qualify(ins, real=True)
    execution, _, _ = fixture(tmp_path, "f2ae", arch="AMD64")
    assert report(execution.run())["paths"][0]["outcome"] == "unsupported"
