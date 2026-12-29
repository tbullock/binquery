"""One-operand IMUL writes a full signed product and defines only CF and OF."""

from copy import deepcopy

import capstone
import pytest
from angr import claripy
from test_binquery import fixture as machine
from test_execution import fixture
from test_real16_forms import replay_defined_flags

from binquery.engine import Analysis
from binquery.execution_replay import replay_witness
from binquery.execution_report import report
from binquery.execution_store import validate_report
from binquery.isa import qualify
from binquery.model import Unsupported
from binquery.queries import compare

IMUL_BX = "f7eb"
UNDEFINED = {"af", "pf", "sf", "zf"}


@pytest.mark.parametrize(
    "ax,bx",
    [
        (188, 320),
        (0, -32768),
        (32767, 1),
        (-32768, 1),
        (-32768, -1),
        (-32768, -32768),
        (-10923, 3),
        (32767, -32768),
        (-7, -3),
    ],
)
def test_signed_product_and_overflow(tmp_path, ax, bx):
    product = ax * bx
    overflow = int(not -32768 <= product <= 32767)
    # Start with the opposite CF and OF to catch a stale flag.
    binary, _, spec = machine(tmp_path, IMUL_BX, flags=0x602 if overflow else 0xE03)
    spec["registers"].update(ax=ax & 0xFFFF, bx=bx & 0xFFFF, dx=0x1234)
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues, analysis.issues
    (state,) = analysis.leaves
    native = replay_defined_flags(analysis, state, UNDEFINED)
    regs = native["registers"]
    assert (regs["dx"] << 16) | regs["ax"] == product & 0xFFFFFFFF
    assert regs["bx"] == bx & 0xFFFF
    assert native["flags"]["cf"] == native["flags"]["of"] == overflow
    assert native["flags"]["if"] == native["flags"]["df"] == 1
    assert not native["events"]


@pytest.mark.parametrize(
    "index,source", list(enumerate(["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]))
)
def test_imul_uses_original_registers(tmp_path, index, source):
    raw = bytes([0xF7, 0xE8 + index]).hex()
    binary, _, spec = machine(tmp_path, raw)
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues, analysis.issues
    (state,) = analysis.leaves
    # Include aliases of both outputs. The machine contract fixes SP at entry.
    product = claripy.SignExt(16, analysis.input_regs["ax"]) * claripy.SignExt(
        16, analysis.input_regs[source]
    )
    overflow = claripy.SignExt(16, product[15:0]) != product
    assert state.solver.satisfiable()
    flag = claripy.If(
        overflow,
        claripy.BVV(1, state.regs.cf.size()),
        claripy.BVV(0, state.regs.cf.size()),
    )
    difference = claripy.Or(
        claripy.Concat(state.regs.dx, state.regs.ax) != product,
        state.regs.cf != flag,
        state.regs.of != flag,
    )
    assert not state.solver.satisfiable(extra_constraints=[difference])
    replay_defined_flags(analysis, state, UNDEFINED)


def test_same_product_different_overflow_for_mul_and_imul(tmp_path):
    signed, _, left = machine(tmp_path, IMUL_BX)
    unsigned, _, right = machine(tmp_path, "f7e3", name="unsigned")
    for spec in (left, right):
        spec["registers"].update(ax=188, bx=320)
    words = compare(signed, unsigned, left, right, ["ax", "dx"])
    assert words["status"] == "EQUIVALENT_WITHIN_MODEL"
    flags = compare(signed, unsigned, left, right, ["cf", "of"])
    assert flags["status"] == "DIFFERENT"
    for side, overflow in [("left", 1), ("right", 0)]:
        replay = flags["replay"][side]
        assert replay["matched"]
        assert replay["flags"]["cf"] == replay["flags"]["of"] == overflow


def test_saved_word_product_and_independent_replay(tmp_path):
    execution, _, _ = fixture(
        tmp_path, IMUL_BX, registers={"ax": 188, "bx": 320, "dx": 0x1234}
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    validate_report(result)
    (path,) = result["paths"]
    assert path["replay"]["matched"] and not path["events"]
    assert (path["registers"]["dx"], path["registers"]["ax"]) == (0, 0xEB00)
    (step,) = path["trace"]
    assert step["after_flags"] == {"cf": 1, "of": 1, "if": 1, "df": 0}
    for key in ("cf", "of"):
        witness = deepcopy(path["witness"])
        witness["trace"][0]["after_flags"][key] = 0
        assert not replay_witness(execution.engines[0], witness)["matched"]


@pytest.mark.parametrize("branch", ["70", "72"])  # JO, JB
def test_negation_overflows_only_at_signed_minimum(tmp_path, branch):
    execution, _, _ = fixture(
        tmp_path,
        IMUL_BX + branch + "0190",
        registers={"ax": {"symbolic": True}, "bx": 0xFFFF},
    )
    result = report(execution.run())
    assert result["complete"] and len(result["paths"]) == 2
    assert all(p["replay"]["matched"] for p in result["paths"])
    for _, state, _, _ in execution.finished:
        taken = len(state.globals["trace"]) == 2
        original = execution.engines[0].input_regs["ax"]
        wrong = original != 0x8000 if taken else original == 0x8000
        assert not state.solver.satisfiable(extra_constraints=[wrong])


@pytest.mark.parametrize("branch,flag", [("74", "ZF"), ("78", "SF"), ("7a", "PF")])
def test_branch_needs_defined_flags(tmp_path, branch, flag):
    execution, _, _ = fixture(tmp_path, IMUL_BX + branch + "0190")
    result = report(execution.run())
    (path,) = result["paths"]
    assert result["status"] == "INCONCLUSIVE" and path["depth"] == 1
    assert "Undefined flag " + flag in path["reason"]

    # TEST AX,AX replaces all three flags before the branch.
    execution, _, _ = fixture(tmp_path, IMUL_BX + "85c0" + branch + "0190")
    result = report(execution.run())
    assert result["complete"] and result["paths"][0]["replay"]["matched"]


def test_imul_into_far_pointer_store(tmp_path):
    # IMUL BX / LES BX,[0200] / MOV ES:[BX],AX / MOV DX,ES:[BX]
    execution, _, _ = fixture(
        tmp_path,
        IMUL_BX + "c41e0002268907268b17",
        registers={"ax": 188, "bx": 320, "es": 0},
        memory=[
            {"address": 0x40200, "hex": "20000020"},
            {"address": 0x20020, "hex": "0000"},
        ],
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    (path,) = result["paths"]
    assert path["replay"]["matched"] and path["depth"] == 4
    assert path["registers"]["dx"] == 0xEB00
    assert [e["value"] for e in path["events"]] == [0x20, 0x2000, 0xEB00, 0xEB00]
    for step in path["trace"]:
        assert step["after_flags"] == {"cf": 1, "of": 1, "if": 1, "df": 0}


def test_pushf_distinguishes_overflow_from_undefined_bits(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        IMUL_BX + "9c",
        registers={"ax": 188, "bx": 320},
        memory=[{"address": 0x77FFE, "hex": "0000"}],
    )
    result = report(execution.run())
    assert result["complete"], result["issues"]
    (path,) = result["paths"]
    assert path["replay"]["matched"]
    assert {bit["flag"] for bit in path["unknown_flags"].values()} == UNDEFINED


@pytest.mark.parametrize(
    "raw",
    [
        "f6eb",  # byte
        "f72f",  # memory
        "0fafd8",  # two operands
        "6bd802",  # three operands, byte immediate
        "69d80001",  # three operands, word immediate
        "66f7eb",
        "67f7eb",
        "2ef7eb",
        "f2f7eb",
        "f3f7eb",
    ],
)
def test_other_forms_remain_unsupported(tmp_path, raw):
    execution, _, _ = fixture(tmp_path, raw)
    result = report(execution.run())
    (path,) = result["paths"]
    assert result["status"] == "INCONCLUSIVE"
    assert path["outcome"] == "unsupported" and path["depth"] == 0


@pytest.mark.parametrize("raw", ["f7eb", "66f7eb", "48f7eb"])
def test_amd64_imul_stays_out_of_scope(raw):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    ins = next(decoder.disasm(bytes.fromhex(raw), 0x400000))
    with pytest.raises(Unsupported):
        qualify(ins, False)
