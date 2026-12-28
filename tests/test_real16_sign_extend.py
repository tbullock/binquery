"""Sign extension of AL and AX in the real mode instruction set."""

import capstone
import pytest
from angr import claripy
from test_binquery import fixture
from test_execution import fixture as execution_fixture

from binquery.engine import FLAGS, Analysis
from binquery.execution_report import report
from binquery.isa import qualify
from binquery.model import Invalid, Unsupported
from binquery.queries import compare
from binquery.replay import replay


@pytest.mark.parametrize("opcode", ["98", "99", "9899"])
@pytest.mark.parametrize("flags", [0x002, 0xED7])
def test_sign_extend_symbolic_and_native(tmp_path, opcode, flags):
    binary, _, spec = fixture(tmp_path, opcode, flags=flags)
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues, analysis.issues
    assert len(analysis.leaves) == 1
    state = analysis.leaves[0]
    expected = analysis.input_regs.copy()
    ax = expected["ax"]
    if opcode.startswith("98"):
        al = ax[7:0]
        high = claripy.If(al[7] == 1, claripy.BVV(255, 8), claripy.BVV(0, 8))
        expected["ax"] = claripy.Concat(high, al)
    if opcode.endswith("99"):
        expected["dx"] = claripy.If(
            expected["ax"][15] == 1, claripy.BVV(65535, 16), claripy.BVV(0, 16)
        )
    differences = [getattr(state.regs, n) != v for n, v in expected.items()]
    assert not state.solver.satisfiable(extra_constraints=[claripy.Or(*differences)])
    for name in [*FLAGS, "af"]:
        assert state.solver.is_true(
            getattr(state.regs, name) == getattr(analysis.initial.regs, name)
        )
    assert not state.globals["events"]
    # Include mixed signs where AL and AX disagree, making a width error visible.
    for value in [0, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFF01, 0xFFFF]:
        witness = analysis.witness(
            state, [ax == value, analysis.input_regs["dx"] == 0x1234]
        )
        witness["expected"]["flags"] = {
            name: (flags >> bit) & 1 for name, bit in FLAGS.items()
        }
        native = replay(analysis, witness)
        assert native["matched"], native["errors"]


@pytest.mark.parametrize(
    "opcode,wrong,register",
    [
        ("98", "b400", "ax"),  # MOV AH,0
        ("99", "ba0000", "dx"),  # MOV DX,0
    ],
)
def test_sign_extension_differs_from_zero_extension(tmp_path, opcode, wrong, register):
    left, _, ls = fixture(tmp_path, opcode)
    right, _, rs = fixture(tmp_path, wrong, name="zero")
    result = compare(left, right, ls, rs, [register])
    assert result["status"] == "DIFFERENT"
    assert result["witness"]["left"]["registers"]["ax"] & (
        0x80 if register == "ax" else 0x8000
    )
    assert all(replayed["matched"] for replayed in result["replay"].values())


def test_saved_trace_names_and_byte_sign(tmp_path):
    execution, _, _ = execution_fixture(
        tmp_path, "9899", registers={"ax": 0x1280, "dx": 0x5678}
    )
    result = report(execution.run())
    assert result["status"] == "COMPLETE", result["issues"]
    path = result["paths"][0]
    assert path["replay"]["matched"]
    assert [ins["mnemonic"] for ins in path["trace"]] == ["cbw", "cwd"]
    registers = path["witness"]["expected"]["registers"]
    assert (registers["ax"], registers["dx"]) == (0xFF80, 0xFFFF)


@pytest.mark.parametrize("opcode", ["98", "99"])
@pytest.mark.parametrize(
    "mode,prefix",
    [
        (capstone.CS_MODE_16, "66"),
        (capstone.CS_MODE_16, "67"),
        (capstone.CS_MODE_16, "f3"),
        (capstone.CS_MODE_16, "2e"),
        (capstone.CS_MODE_64, ""),
        (capstone.CS_MODE_64, "66"),
        (capstone.CS_MODE_64, "48"),
    ],
)
def test_sign_extension_does_not_admit_other_forms(mode, prefix, opcode):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, mode)
    decoder.detail = True
    ins = next(decoder.disasm(bytes.fromhex(prefix + opcode), 0x11000))
    with pytest.raises(Unsupported):
        qualify(ins, mode == capstone.CS_MODE_16)


@pytest.mark.parametrize(
    "missing,symbolic,expected",
    [
        (["cs", "es"], [], "CS, ES"),
        (["es"], [], "ES"),
        (["ss"], ["ds", "sp"], "DS, SS, SP"),
    ],
)
def test_missing_concrete_real_registers(tmp_path, missing, symbolic, expected):
    binary, _, spec = fixture(tmp_path, "98")
    for name in missing:
        del spec["registers"][name]
    for name in symbolic:
        spec["registers"][name] = {"symbolic": True}
    with pytest.raises(Invalid, match="missing or symbolic " + expected):
        Analysis(binary, spec)


@pytest.mark.parametrize("explicit", [True, False])
def test_real_code_range_identifies_its_segment(tmp_path, explicit):
    binary, _, spec = fixture(tmp_path, "98")
    if explicit:
        spec["code"][0]["segment"] = 0x2000
    else:
        spec["registers"]["cs"] = 0x2000
    with pytest.raises(
        Unsupported, match="Code wraps the declared CS segment"
    ) as error:
        Analysis(binary, spec)
    source = "declared" if explicit else "inferred"
    assert f"{source} CS=0x2000" in str(error.value)
    assert "0x11000" in str(error.value)
    assert "0x20000-0x2ffff" in str(error.value)


def test_real_stop_identifies_bad_address_and_all_segment_ranges(tmp_path):
    binary, _, spec = fixture(tmp_path, "9899")
    spec["code"] = [
        {"address": 0x11000, "offset": 0, "size": 1},
        {"address": 0x50100, "segment": 0x5000, "offset": 1, "size": 1},
    ]
    spec["stops"] = [
        {"address": 0x5FFFF, "kind": "boundary"},
        {"address": 0x60000, "kind": "boundary"},
    ]
    with pytest.raises(Unsupported, match="Exits must share") as error:
        Analysis(binary, spec)
    message = str(error.value)
    assert "stop 0x60000" in message
    assert "0x10000-0x1ffff" in message
    assert "0x50000-0x5ffff" in message


@pytest.mark.parametrize(
    "arch,names",
    [
        ("x86:LE:16:Real Mode", ["cbw", "cwd"]),
        ("X86", ["cwde", "cdq"]),
        ("AMD64", ["cwde", "cdq"]),
    ],
)
def test_sign_extension_inspection_respects_mode(tmp_path, arch, names):
    from binquery.cli import inspect_file, parser

    binary = tmp_path / "sign.bin"
    binary.write_bytes(bytes.fromhex("9899"))
    args = parser().parse_args(
        ["inspect", str(binary), "--format", "blob", "--arch", arch]
    )
    assert [
        row["instruction"].strip() for row in inspect_file(args)["instructions"]
    ] == names
