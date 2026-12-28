"""Operand-size MOV from compiled AMD64 record updates."""

import capstone
import pytest
from angr import claripy
from test_binquery import fixture
from test_execution import fixture as execution_fixture

from binquery.engine import FLAGS, Analysis
from binquery.execution_report import report
from binquery.isa import qualify
from binquery.model import Unsupported
from binquery.queries import compare
from binquery.replay import replay


@pytest.mark.parametrize("flags", [0x202, 0xAD7])
@pytest.mark.parametrize(
    "code,source,destination,index",
    [
        ("6689c8", "rcx", "rax", 0),
        ("668bc1", "rcx", "rax", 0),
        ("664589d9", "r11", "r9", 0),
        ("66894b0a", "rcx", None, 0),
        ("668b4b0a", None, "rcx", 0),
        ("6647895c910a", "r11", None, 2),
        ("66478b5c910a", None, "r11", 2),
    ],
)
def test_word_mov_full_domain_preservation_and_native(
    tmp_path, code, source, destination, index, flags
):
    base = 0x600000
    address = base + index * 4 + 10
    binary, _, spec = fixture(
        tmp_path,
        code,
        arch="AMD64",
        flags=flags,
        registers={"rsp": 0x700000, "rbx": base, "r9": base, "r10": index},
        memory=[{"address": base, "size": 32, "symbolic": True}],
    )
    # Keep the extended register destination symbolic too.
    if destination == "r9":
        spec["registers"].pop("r9")
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues, analysis.issues
    assert len(analysis.leaves) == 1
    state, initial = analysis.leaves[0], analysis.initial
    value = (
        analysis.input_regs[source][15:0]
        if source
        else initial.memory.load(address, 2, endness="Iend_LE", inspect=False)
    )
    for name, before in analysis.input_regs.items():
        expected = (
            claripy.Concat(before[63:16], value) if name == destination else before
        )
        assert not state.solver.satisfiable(
            extra_constraints=[getattr(state.regs, name) != expected]
        )
    for offset in range(32):
        expected = initial.memory.load(base + offset, 1, inspect=False)
        if destination is None and address <= base + offset < address + 2:
            bit = 8 * (base + offset - address)
            expected = value[bit + 7 : bit]
        assert not state.solver.satisfiable(
            extra_constraints=[
                state.memory.load(base + offset, 1, inspect=False) != expected
            ]
        )
    assert state.solver.is_true(state.regs.eflags == initial.regs.eflags)
    for word in [0, 0x7FFF, 0x8000, 0xFFFF]:
        witness = analysis.witness(state, [value == word])
        witness["expected"]["flags"] = {
            name: (flags >> bit) & 1 for name, bit in FLAGS.items()
        }
        result = replay(analysis, witness)
        assert result["matched"], result["errors"]


@pytest.mark.parametrize("opcode", ["89", "8b"])
def test_word_mov_unaligned_page_boundary(tmp_path, opcode):
    # R9 + 10 points to the last byte of a page; the word spans two pages.
    execution, _, _ = execution_fixture(
        tmp_path,
        "6647" + opcode + "5c910a",
        arch="AMD64",
        registers={"r9": 0x600FF5, "r10": 0, "r11": {"symbolic": True}},
        memory=[{"address": 0x600FFE, "size": 4, "symbolic": True}],
    )
    result = report(execution.run())
    assert result["status"] == "COMPLETE", result["issues"]
    assert result["metrics"]["replays"] == 1
    assert result["metrics"]["replay_failures"] == 0


@pytest.mark.parametrize("opcode,permissions", [("89", "r"), ("8b", "w")])
def test_word_mov_respects_memory_permissions(tmp_path, opcode, permissions):
    execution, _, _ = execution_fixture(
        tmp_path,
        "6647" + opcode + "5c910a",
        arch="AMD64",
        registers={"r9": 0x600000, "r10": 0},
        memory=[{"address": 0x60000A, "hex": "aabb", "permissions": permissions}],
    )
    execution.run()
    assert execution.finished[0][2] == "unsupported"
    assert "permission" in execution.finished[0][3]


@pytest.mark.parametrize("opcode", ["89", "8b"])
def test_word_mov_requires_both_bytes_mapped(tmp_path, opcode):
    execution, _, _ = execution_fixture(
        tmp_path,
        "6647" + opcode + "5c910a",
        arch="AMD64",
        registers={"r9": 0x600000, "r10": 0},
        memory=[{"address": 0x60000A, "hex": "aa"}],
    )
    result = report(execution.run())
    assert result["status"] == "INCONCLUSIVE"
    assert result["issues"][0]["kind"] == "unsupported"


def test_word_mov_detects_accidental_dword_store(tmp_path):
    registers = {"rsp": 0x700000, "r9": 0x600000, "r10": 0}
    memory = [{"address": 0x60000A, "size": 8, "symbolic": True}]
    left, _, ls = fixture(
        tmp_path, "6647895c910a", arch="AMD64", registers=registers, memory=memory
    )
    right, _, rs = fixture(
        tmp_path,
        "47895c910a",
        name="wrong",
        arch="AMD64",
        registers=registers,
        memory=memory,
    )
    result = compare(
        left,
        right,
        ls,
        rs,
        [],
        comparison={
            "schema": 1,
            "memory": [
                {"name": "record", "left": 0x60000A, "right": 0x60000A, "size": 8}
            ],
        },
    )
    assert result["status"] == "DIFFERENT"
    assert all(r["matched"] for r in result["replay"].values())


@pytest.mark.parametrize(
    "code",
    [
        "666689d8",  # Duplicate operand-size prefix.
        "f36689d8",  # REP is unrelated to a scalar MOV.
        "f26689d8",  # REPNE.
        "64668903",  # FS override.
        "67668903",  # Address-size override.
        "664889d8",  # REX.W overrides the word operand size.
        "486689d8",  # REX before a legacy prefix.
        "6688d8",  # Redundant prefix on byte MOV.
        "66b83412",  # Immediate MOV is outside this qualification.
        "66c7c33412",  # Register-immediate C7 remains outside qualification.
        "668cd8",  # Segment register MOV.
        "6601d8",  # Word ADD remains outside this qualification.
        "660f95c0",  # SETcc does not need an operand-size prefix.
    ],
)
def test_word_mov_does_not_admit_other_prefixed_forms(code):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    ins = next(decoder.disasm(bytes.fromhex(code), 0x400000))
    with pytest.raises(Unsupported):
        qualify(ins, False)


def test_real16_operand_size_override_still_rejected():
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    decoder.detail = True
    ins = next(decoder.disasm(bytes.fromhex("6689c8"), 0x11000))
    with pytest.raises(Unsupported):
        qualify(ins, True)
