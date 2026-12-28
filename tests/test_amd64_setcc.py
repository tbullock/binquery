"""SETcc from ordinary compiled AMD64 Boolean expressions."""

import pytest
from angr import claripy
from test_binquery import fixture
from test_execution import fixture as execution_fixture

from binquery.engine import Analysis
from binquery.model import Unsupported
from binquery.queries import compare
from binquery.replay import replay


def predicates(a, b):
    result = a - b
    cf, zf = claripy.ULT(a, b), result == 0
    sf = result[63] == 1
    of = ((a ^ b) & (a ^ result))[63] == 1
    # Even parity of the low result byte, independent of the lifter's flags.
    parity = result[0]
    for bit in range(1, 8):
        parity = parity ^ result[bit]
    pf = parity == 0
    return [
        of,
        ~of,
        cf,
        ~cf,
        zf,
        ~zf,
        cf | zf,
        ~(cf | zf),
        sf,
        ~sf,
        pf,
        ~pf,
        sf != of,
        sf == of,
        zf | (sf != of),
        ~(zf | (sf != of)),
    ]


@pytest.mark.parametrize("condition", range(16))
@pytest.mark.parametrize("destination", ["register", "memory"])
def test_amd64_setcc_full_domain_and_native_boundaries(
    tmp_path, condition, destination
):
    # CMP RDI,RSI; SETcc DL or SETcc byte [RBX]. Only the selected byte changes.
    code = (
        "4839f7"
        + bytes(
            [0x0F, 0x90 + condition, 0xC2 if destination == "register" else 0x03]
        ).hex()
    )
    binary, _, spec = fixture(
        tmp_path,
        code,
        arch="AMD64",
        registers={"rsp": 0x700000, "rbx": 0x600000},
        memory=[{"address": 0x600000, "symbolic": True, "size": 2}],
    )
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues, analysis.issues
    assert len(analysis.leaves) == 1
    state = analysis.leaves[0]
    a, b = analysis.input_regs["rdi"], analysis.input_regs["rsi"]
    expected = claripy.If(
        predicates(a, b)[condition], claripy.BVV(1, 8), claripy.BVV(0, 8)
    )
    actual = (
        state.regs.dl
        if destination == "register"
        else state.memory.load(0x600000, 1, inspect=False)
    )
    assert not state.solver.satisfiable(extra_constraints=[actual != expected])
    if destination == "register":
        assert not state.solver.satisfiable(
            extra_constraints=[state.regs.rdx[63:8] != analysis.input_regs["rdx"][63:8]]
        )
        assert state.solver.is_true(
            state.memory.load(0x600000, 2, inspect=False) == analysis.input_memory[0][1]
        )
    else:
        assert not state.solver.satisfiable(
            extra_constraints=[state.regs.rdx != analysis.input_regs["rdx"]]
        )
        assert state.solver.is_true(
            state.memory.load(0x600001, 1, inspect=False)
            == analysis.input_memory[0][1][7:0]
        )
    for left, right in [
        (0, 0),
        (0, 1),
        (1, 0),
        (0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
        (0x8000000000000000, 1),
        (0, 255),
    ]:
        witness = analysis.witness(state, [a == left, b == right])
        native = replay(analysis, witness)
        assert native["matched"], native["errors"]


def test_setcc_boolean_compiler_shape_detects_wrong_predicate(tmp_path):
    # CMP byte [RSI],0; SETNE DL; CMP ECX,7; SETNE CL; AND CL,DL.
    code = "803e000f95c283f9070f95c120d1"
    regs = {
        "rsp": 0x700000,
        "rsi": 0x600000,
        "rcx": {"symbolic": True, "min": 0, "max": 15},
    }
    mem = [{"address": 0x600000, "symbolic": True, "size": 1}]
    left, _, sa = fixture(tmp_path, code, arch="AMD64", registers=regs, memory=mem)
    right, _, sb = fixture(
        tmp_path,
        code.replace("83f907", "83f906"),
        name="wrong",
        arch="AMD64",
        registers=regs,
        memory=mem,
    )
    result = compare(left, right, sa, sb, ["rcx"])
    assert result["status"] == "DIFFERENT"
    assert all(r["matched"] for r in result["replay"].values())


def test_saved_execution_setcc_respects_memory_permissions(tmp_path):
    execution, _, _ = execution_fixture(
        tmp_path,
        "4839f70f9503",
        arch="AMD64",
        registers={"rbx": 0x600000},
        memory=[{"address": 0x600000, "hex": "aa", "permissions": "r"}],
    )
    execution.run()
    assert execution.finished[0][2] == "unsupported"
    assert "permission" in execution.finished[0][3]


def test_qualification_does_not_expand_real16_or_prefixes(tmp_path):
    import capstone

    from binquery.isa import qualify

    for bits, raw in [
        (capstone.CS_MODE_16, "0f95c2"),
        (capstone.CS_MODE_64, "660f95c2"),
        (capstone.CS_MODE_64, "640f9500"),
    ]:
        decoder = capstone.Cs(capstone.CS_ARCH_X86, bits)
        decoder.detail = True
        ins = next(decoder.disasm(bytes.fromhex(raw), 0x1000))
        with pytest.raises(Unsupported):
            qualify(ins, bits == capstone.CS_MODE_16)
