"""High-word borrow propagation with the real-mode SBB reg16, 0 form."""

import pytest
from angr import claripy
from test_binquery import fixture
from test_execution import fixture as execution_fixture

from binquery.engine import Analysis
from binquery.execution_report import report
from binquery.replay import replay


@pytest.mark.parametrize("carry", [0, 1])
def test_sbb_word_and_six_flags_over_all_inputs(tmp_path, carry):
    binary, _, spec = fixture(tmp_path, "83da00", flags=0x202 | carry)
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues and len(analysis.leaves) == 1
    state = analysis.leaves[0]
    high = analysis.input_regs["dx"]
    expected = high - carry
    # A borrow from a zero high word wraps to FFFF. Only 8000 - 1
    # overflows signed arithmetic. The low nibble behaves like a small word.
    bits = [expected[n] == 1 for n in range(8)]
    odd = bits[0]
    for bit in bits[1:]:
        odd = odd != bit
    conditions = {
        "cf": high < carry,
        "af": high[3:0] < carry,
        "of": high == 0x8000 if carry else claripy.BoolV(False),
        "zf": expected == 0,
        "sf": expected[15] == 1,
        "pf": ~odd,
    }
    differences = [state.regs.dx != expected]
    for name, condition in conditions.items():
        flag = getattr(state.regs, name)
        differences.append(
            flag
            != claripy.If(
                condition, claripy.BVV(1, flag.size()), claripy.BVV(0, flag.size())
            )
        )
    assert not state.solver.satisfiable(extra_constraints=[claripy.Or(*differences)])
    assert not state.globals["events"]


def test_sbb_propagates_negation_across_words(tmp_path):
    # Negate the high and low words separately, then propagate the low borrow.
    binary, _, spec = fixture(tmp_path, "f7daf7d883da00")
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues and len(analysis.leaves) == 1
    state = analysis.leaves[0]
    value = claripy.Concat(analysis.input_regs["dx"], analysis.input_regs["ax"])
    result = claripy.Concat(state.regs.dx, state.regs.ax)
    assert not state.solver.satisfiable(extra_constraints=[result != -value])
    for n in (0, 1, 0x10000, 0x7FFFFFFF, 0x80000000, 0x80000001, 0xFFFFFFFF):
        witness = analysis.witness(state, [value == n])
        native = replay(analysis, witness)
        assert native["matched"], native["errors"]


@pytest.mark.parametrize(
    "index,reg", list(enumerate(["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]))
)
@pytest.mark.parametrize("carry", [0, 1])
def test_sbb_replay_registers_and_flags(tmp_path, index, reg, carry):
    # CMP establishes CF independently of the destination register value.
    high = [0, 1, 0x8000, 0x10, 0x8001, 0xFFFF, 0x101, 0x80][index]
    setup = ("83fb" if reg != "bx" else "83f8") + ("ff" if carry else "00")
    execution, _, _ = execution_fixture(
        tmp_path, setup + f"83{0xD8 + index:02x}00", registers={reg: high}
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    path = result["paths"][0]
    assert path["replay"]["matched"]
    compare, subtract = path["trace"]
    assert compare["after_flags"]["cf"] == carry
    assert subtract["after"][reg] == (high - carry) & 0xFFFF
    assert subtract["after_flags"]["af"] == ((high & 15) < carry)
    assert subtract["after_flags"]["of"] == (carry and high == 0x8000)


@pytest.mark.parametrize("setup", ["c1e010", "f7f1", "f7f19c9d"])
def test_sbb_requires_defined_carry(tmp_path, setup):
    # SHL by the operand width or DIV leaves CF undefined, including after
    # a PUSHF / POPF round trip.
    execution, _, _ = execution_fixture(
        tmp_path,
        setup + "83da00",
        registers={"cx": 3},
        memory=[{"address": 0x77FFE, "hex": "0000"}],
    )
    result = report(execution.run())
    path = result["paths"][0]
    assert path["outcome"] == "unsupported" and "CF" in path["reason"]
    assert path["stop"] == 0x11000 + len(bytes.fromhex(setup))


@pytest.mark.parametrize(
    "raw",
    [
        "83da01",
        "83daff",
        "81da0000",
        "1bda",
        "80da00",
        "831f00",
        "6683da00",
        "2683da00",
    ],
)
def test_sbb_rejects_other_forms(tmp_path, raw):
    binary, _, spec = fixture(tmp_path, raw)
    analysis = Analysis(binary, spec).explore()
    assert not analysis.leaves and analysis.issues[0]["kind"] == "UNSUPPORTED"
    assert analysis.steps == 0


def test_sbb_real_mode_only(tmp_path):
    binary, _, spec = fixture(tmp_path, "83da00", arch="AMD64")
    analysis = Analysis(binary, spec).explore()
    assert not analysis.leaves and analysis.issues[0]["kind"] == "UNSUPPORTED"
