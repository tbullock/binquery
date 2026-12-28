"""Nontrapping real-mode DIV/IDIV and the boundaries of their proof domain."""

import capstone
import pytest
from test_binquery import fixture
from test_execution import fixture as execution_fixture
from test_real16_forms import replay_defined_flags

from binquery.engine import Analysis
from binquery.execution_report import report
from binquery.isa import qualify
from binquery.model import Unsupported
from binquery.replay import replay

UNDEFINED = {"cf", "of", "pf", "zf", "sf", "af"}


@pytest.mark.parametrize(
    "opcode,dividend,divisor,quotient,remainder",
    [
        ("f7f1", 0, 1, 0, 0),
        ("f7f1", 0xFFFEFFFF, 0xFFFF, 0xFFFF, 0xFFFE),
        ("f7f9", -7, 2, -3, -1),
        ("f7f9", 7, -2, -3, 1),
        ("f7f9", -7, -2, 3, -1),
        ("f7f9", -1, 2, 0, -1),
        ("f7f9", -65537, 2, -32768, -1),
        ("f7f9", 65537, -2, -32768, 1),
        ("f7f9", 65535, 2, 32767, 1),
        ("f7f9", 1 << 30, -32768, -32768, 0),
        ("f7f9", -(1 << 30) + 1, -32768, 32767, -32767),
    ],
)
def test_word_division_matches_unicorn(
    tmp_path, opcode, dividend, divisor, quotient, remainder
):
    binary, _, spec = fixture(tmp_path, opcode, flags=0xED7)
    spec["registers"].update(
        ax=dividend & 0xFFFF, dx=(dividend >> 16) & 0xFFFF, cx=divisor & 0xFFFF
    )
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues, analysis.issues
    (state,) = analysis.leaves
    replayed = replay_defined_flags(analysis, state, UNDEFINED)
    assert not replayed["events"]
    assert replayed["registers"]["ax"] == quotient & 0xFFFF
    assert replayed["registers"]["dx"] == remainder & 0xFFFF


@pytest.mark.parametrize(
    "opcode,ax,dx,quotient,remainder",
    [
        ("f7f0", 4, 1, 16385, 0),  # DIV AX
        ("f7f8", 0xFFFB, 0xFFFF, 1, 0),  # IDIV AX
        ("f7fa", 0xFFFB, 0xFFFF, 5, 0),  # IDIV DX
    ],
)
def test_divisor_is_read_before_destinations_are_written(
    tmp_path, opcode, ax, dx, quotient, remainder
):
    binary, _, spec = fixture(tmp_path, opcode)
    spec["registers"].update(ax=ax, dx=dx)
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues, analysis.issues
    actual = replay_defined_flags(analysis, analysis.leaves[0], UNDEFINED)["registers"]
    assert (actual["ax"], actual["dx"]) == (quotient, remainder)


@pytest.mark.parametrize("opcode", ["f7f1", "f7f9"])
def test_possible_zero_divisor_cannot_be_constrained_away(tmp_path, opcode):
    binary, _, spec = fixture(tmp_path, opcode)
    spec["registers"].update(ax=5, dx=0, cx={"symbolic": True, "max": 1})
    analysis = Analysis(binary, spec).explore()
    assert not analysis.leaves and analysis.steps == 0
    assert "divisor can be zero" in analysis.issues[0]["reason"]


@pytest.mark.parametrize(
    "opcode,dividend,divisor",
    [
        ("f7f1", 1 << 16, 1),
        ("f7f1", 0xFFFFFFFF, 0xFFFF),
        ("f7f9", 32768, 1),
        ("f7f9", -32768, -1),
        ("f7f9", -65538, 2),
        ("f7f9", 65538, -2),
        ("f7f9", -(1 << 30), -32768),
        ("f7f9", -(1 << 31), -1),
    ],
)
def test_word_division_overflow(tmp_path, opcode, dividend, divisor):
    binary, _, spec = fixture(tmp_path, opcode)
    spec["registers"].update(
        ax=dividend & 0xFFFF, dx=(dividend >> 16) & 0xFFFF, cx=divisor & 0xFFFF
    )
    analysis = Analysis(binary, spec).explore()
    assert not analysis.leaves and analysis.steps == 0
    assert "quotient can overflow" in analysis.issues[0]["reason"]


def test_one_unsafe_signed_input_blocks_the_path(tmp_path):
    # CWD; IDIV CX. Among all signed AX inputs only -32768 / -1 overflows.
    binary, _, spec = fixture(tmp_path, "99f7f9")
    spec["registers"]["cx"] = 0xFFFF
    analysis = Analysis(binary, spec).explore()
    assert not analysis.leaves and analysis.steps == 1
    assert "quotient can overflow" in analysis.issues[0]["reason"]


def test_unsigned_division_guarded_by_branch(tmp_path):
    binary, _, spec = fixture(tmp_path, "85c97402f7f1")  # TEST CX,CX; JZ stop; DIV CX
    spec["registers"]["dx"] = 0
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues and len(analysis.leaves) == 2
    for state in analysis.leaves:
        assert replay(analysis, analysis.witness(state))["matched"]


def test_cwd_idiv_with_symbolic_operands(tmp_path):
    binary, _, spec = fixture(tmp_path, "99f7f9")
    spec["registers"]["cx"] = {"symbolic": True, "min": 1, "max": 4}
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues, analysis.issues
    (state,) = analysis.leaves
    for dividend, divisor in [(-32768, 1), (-17, 4), (-3, 2), (0, 3), (32767, 4)]:
        witness = analysis.witness(
            state,
            [
                analysis.input_regs["ax"] == (dividend & 0xFFFF),
                analysis.input_regs["cx"] == divisor,
            ],
        )
        native = replay(analysis, witness)
        assert native["matched"], native["errors"]


@pytest.mark.parametrize(
    "branch", ["720190", "740190", "700190", "780190", "7a0190", "11c0"]
)
def test_undefined_flags_cannot_control_branch_or_adc(tmp_path, branch):
    binary, _, spec = fixture(tmp_path, "99f7f9" + branch)
    spec["registers"]["cx"] = 4
    analysis = Analysis(binary, spec).explore()
    assert not analysis.leaves
    assert "Undefined flag" in analysis.issues[0]["reason"]


def test_signed_remainder_test_redefines_condition_flags(tmp_path):
    # Select 10 when the signed remainder is zero and 30 otherwise.
    execution, _, _ = execution_fixture(
        tmp_path,
        "99f7f98bc285c07405b81e00eb03b80a00",
        registers={"ax": {"symbolic": True}, "cx": 4},
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    paths = result["paths"]
    assert len(paths) == 2 and all(p["replay"]["matched"] for p in paths)
    assert {p["witness"]["expected"]["registers"]["ax"] for p in paths} == {10, 30}
    for path in paths:
        assert set(path["trace"][1]["after_flags"]) == {"if", "df"}


def test_pushf_preserves_undefined_bits_as_unknown(tmp_path):
    execution, _, _ = execution_fixture(
        tmp_path,
        "f7f19c",
        registers={"cx": 4},
        memory=[{"address": 0x77FFE, "hex": "0000"}],
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    path = result["paths"][0]
    assert path["replay"]["matched"]
    assert {item["flag"] for item in path["unknown_flags"].values()} == UNDEFINED


def test_saved_undefined_bits_cannot_be_dividend(tmp_path):
    execution, _, _ = execution_fixture(
        tmp_path,
        "31c09c58f7f1",  # Save undefined AF, pop into AX, then divide.
        registers={"cx": 4},
        memory=[{"address": 0x77FFE, "hex": "0000"}],
    )
    result = report(execution.run())
    assert not result["complete"]
    assert "Undefined processor bit" in result["paths"][0]["reason"]


@pytest.mark.parametrize(
    "mode,raw",
    [
        (capstone.CS_MODE_16, code)
        for code in (
            "f6f1",
            "f6f9",
            "f737",
            "f73f",
            "2ef73f",
            "66f7f1",
            "67f7f9",
            "f3f7f9",
        )
    ]
    + [(capstone.CS_MODE_64, code) for code in ("f7f1", "48f7f9", "66f7f9")],
)
def test_other_division_forms_are_unsupported(mode, raw):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, mode)
    decoder.detail = True
    ins = next(decoder.disasm(bytes.fromhex(raw), 0x11000))
    with pytest.raises(Unsupported):
        qualify(ins, mode == capstone.CS_MODE_16)
