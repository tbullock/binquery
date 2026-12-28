"""Word-immediate stores used when a compiler combines adjacent byte writes."""

import capstone
import pytest
from test_binquery import fixture
from test_execution import fixture as execution_fixture

from binquery.engine import FLAGS, Analysis
from binquery.execution_report import report
from binquery.isa import qualify
from binquery.model import Unsupported
from binquery.queries import compare
from binquery.replay import replay


@pytest.mark.parametrize("value", [0, 1, 0x7FFF, 0x8000, 0xFF01, 0xFFFF])
@pytest.mark.parametrize("flags", [0x202, 0xAD7])
@pytest.mark.parametrize("indexed", [False, True])
def test_word_immediate_preserves_neighbors_registers_and_flags(
    tmp_path, value, flags, indexed
):
    base = 0x600000
    offset = 14 if indexed else 0
    code = ("6643c7448806" if indexed else "66c703") + value.to_bytes(2, "little").hex()
    binary, _, spec = fixture(
        tmp_path,
        code,
        arch="AMD64",
        flags=flags,
        registers={"rsp": 0x700000, "rbx": base, "r8": base, "r9": 2},
        memory=[{"address": base, "size": 32, "symbolic": True}],
    )
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues, analysis.issues
    assert len(analysis.leaves) == 1
    state = analysis.leaves[0]
    for name, initial in analysis.input_regs.items():
        assert state.solver.is_true(getattr(state.regs, name) == initial)
    assert state.solver.is_true(state.regs.eflags == analysis.initial.regs.eflags)
    for byte in range(32):
        expected = analysis.initial.memory.load(base + byte, 1, inspect=False)
        if offset <= byte < offset + 2:
            expected = (value >> (8 * (byte - offset))) & 255
        assert not state.solver.satisfiable(
            extra_constraints=[
                state.memory.load(base + byte, 1, inspect=False) != expected
            ]
        )
    witness = analysis.witness(state)
    expected = bytearray.fromhex(witness["memory"][0]["hex"])
    expected[offset : offset + 2] = value.to_bytes(2, "little")
    witness["expected"]["memory"] = [
        {"name": "record", "address": base, "hex": expected.hex()}
    ]
    witness["expected"]["flags"] = {
        name: (flags >> bit) & 1 for name, bit in FLAGS.items()
    }
    result = replay(analysis, witness)
    assert result["matched"], result["errors"]


@pytest.mark.parametrize(
    "base,address,size,permissions,expected",
    [
        (0x600FF9, 0x600FFE, 4, "rw", "COMPLETE"),  # Store spans two pages.
        (0x600000, 0x600006, 2, "r", "INCONCLUSIVE"),
        (0x600000, 0x600006, 1, "rw", "INCONCLUSIVE"),
    ],
)
def test_word_immediate_mapping_boundaries(
    tmp_path, base, address, size, permissions, expected
):
    execution, _, _ = execution_fixture(
        tmp_path,
        "6643c744880601ff",
        arch="AMD64",
        registers={"r8": base, "r9": 0},
        memory=[
            {
                "address": address,
                "size": size,
                "symbolic": True,
                "permissions": permissions,
            }
        ],
    )
    result = report(execution.run())
    assert result["status"] == expected, result["issues"]
    if expected == "COMPLETE":
        assert result["metrics"]["replays"] == 1
        assert result["metrics"]["replay_failures"] == 0
    else:
        assert result["issues"][0]["kind"] == "unsupported"
        assert "permission" in result["issues"][0]["reason"]


@pytest.mark.parametrize(
    "other,expected",
    [
        ("43c64488060143c6448807ff", "EQUIVALENT_WITHIN_MODEL"),
        ("43c64488060143c6448807fe", "DIFFERENT"),
        ("43c744880601ff0000", "DIFFERENT"),
    ],
)
def test_combined_constant_store_matches_two_byte_stores(tmp_path, other, expected):
    registers = {"rsp": 0x700000, "r8": 0x600000, "r9": 0}
    memory = [{"address": 0x600000, "size": 16, "symbolic": True}]
    left, _, ls = fixture(
        tmp_path, "6643c744880601ff", arch="AMD64", registers=registers, memory=memory
    )
    right, _, rs = fixture(
        tmp_path, other, name="other", arch="AMD64", registers=registers, memory=memory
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
                {"name": "record", "left": 0x600000, "right": 0x600000, "size": 16}
            ],
        },
    )
    assert result["status"] == expected
    if expected == "DIFFERENT":
        assert all(r["matched"] for r in result["replay"].values())


@pytest.mark.parametrize(
    "code",
    [
        "6666c7033412",  # Duplicate operand-size prefix.
        "f366c7033412",  # REP.
        "f266c7033412",  # REPNE.
        "6466c7033412",  # Segment override.
        "6766c7033412",  # Address-size override.
        "6648c70334120000",  # REX.W changes the width.
        "4866c7033412",  # REX before a legacy prefix.
        "66c60312",  # Redundant prefix on a byte store.
        "66c7c33412",  # Register-immediate C7 is outside this extension.
        "66bb3412",  # B8+register immediate encoding.
        "66c7f83412",  # C7 /7 XBEGIN is not C7 /0 MOV.
    ],
)
def test_word_immediate_rejects_unqualified_forms(code):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    ins = next(decoder.disasm(bytes.fromhex(code), 0x400000))
    with pytest.raises(Unsupported):
        qualify(ins, False)


def test_real16_immediate_operand_override_still_rejected():
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    decoder.detail = True
    ins = next(decoder.disasm(bytes.fromhex("66c70334120000"), 0x11000))
    with pytest.raises(Unsupported):
        qualify(ins, True)
