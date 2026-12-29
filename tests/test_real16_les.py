"""Real-mode LES loads a far pointer in two independently observed reads."""

from copy import deepcopy

import pytest
from test_binquery import fixture as machine
from test_execution import fixture

from binquery.engine import Analysis
from binquery.execution_queries import ask
from binquery.execution_replay import replay_witness
from binquery.execution_report import report
from binquery.execution_store import restore, save, validate_report
from binquery.queries import compare, query
from binquery.replay import replay

LES = "c41e0002"  # LES BX,[0200]
ROUND_TRIP = LES + "268907268b17"  # MOV ES:[BX],AX then MOV DX,ES:[BX]
POINTER = {"address": 0x40200, "hex": "20000020"}
RAM = [POINTER, {"address": 0x20020, "hex": "0000"}]


def complete(execution):
    result = report(execution.run())
    assert result["complete"], result["issues"]
    validate_report(result)
    (path,) = result["paths"]
    assert path["replay"]["matched"], path["replay"]
    return result, path


def test_les_load_store_read_and_byte_evidence(tmp_path):
    execution, _, _ = fixture(
        tmp_path, ROUND_TRIP, registers={"ax": 0x3142}, memory=RAM
    )
    result, p = complete(execution)
    assert p["depth"] == 3 and p["stop"] == 0x1100A
    assert p["registers"]["bx"] == 0x20
    assert p["registers"]["es"] == 0x2000
    assert p["registers"]["dx"] == 0x3142
    assert [
        (e["step"], e["kind"], e["address"], e["size"], e["value"]) for e in p["events"]
    ] == [
        (1, "read", 0x40200, 2, 0x20),
        (1, "read", 0x40202, 2, 0x2000),
        (2, "write", 0x20020, 2, 0x3142),
        (3, "read", 0x20020, 2, 0x3142),
    ]
    assert [(b["address"], b["value"]) for b in p["final_written_bytes"]] == [
        (0x20020, 0x42),
        (0x20021, 0x31),
    ]
    for i in range(4):
        hit = ask(
            result, {"kind": "access", "access": "read", "range": [0x40200 + i, 1]}
        )
        assert [(m["id"], m["instruction"]) for m in hit["matches"]] == [
            (f"m{i // 2}", 0x11000)
        ]
    last = ask(result, {"kind": "last-write", "site": 0x11007})
    assert [b["writers"][0]["writer"] for b in last["matches"][0]["bytes"]] == [
        "m2",
        "m2",
    ]
    # Replay must independently detect either a changed read or a wrong ES.
    witness = deepcopy(p["witness"])
    witness["expected"]["events"][1]["value"] ^= 1
    assert not replay_witness(execution.engines[0], witness)["matched"]
    witness = deepcopy(p["witness"])
    witness["trace"][0]["after"]["es"] ^= 1
    assert not replay_witness(execution.engines[0], witness)["matched"]


@pytest.mark.parametrize(
    "code,regs,source,dest",
    [
        ("c41f", {"bx": 0x201}, 0x40201, "bx"),
        ("26c41f", {"bx": 0x200}, 0xA0200, "bx"),
        ("c46bfe", {"bp": 0x200, "di": 4}, 0x70202, "bp"),
        ("3ec46e00", {"bp": 0x200}, 0x40200, "bp"),
        ("36c41f", {"bx": 0x200}, 0x70200, "bx"),
        ("2ec41e0002", {}, 0x10200, "bx"),
        ("c4980200", {"bx": 0xFFFF, "si": 1}, 0x40002, "bx"),
        ("c41efcff", {}, 0x4FFFC, "bx"),
    ],
)
def test_effective_address_uses_old_registers(tmp_path, code, regs, source, dest):
    execution, _, _ = fixture(
        tmp_path, code, registers=regs, memory=[dict(POINTER, address=source)]
    )
    _, p = complete(execution)
    assert [e["address"] for e in p["events"]] == [source, source + 2]
    assert p["registers"]["es"] == 0x2000
    assert p["registers"][dest] == 0x20


@pytest.mark.parametrize(
    "index,name", list(enumerate(["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]))
)
def test_machine_all_destinations_keep_flags_and_input_state(tmp_path, index, name):
    code = bytes([0xC4, 6 + (index << 3), 0, 2]).hex()
    binary, _, spec = machine(tmp_path, code, flags=0xED7, memory=[POINTER])
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues
    (state,) = analysis.leaves
    assert not analysis.initial.globals["events"]
    assert state.solver.eval(analysis.initial.regs.es) == 0xA000
    assert state.solver.eval(getattr(state.regs, name)) == 0x20
    for flag in ["cf", "pf", "af", "zf", "sf", "df", "of", "if"]:
        assert state.solver.is_true(
            getattr(state.regs, flag) == getattr(analysis.initial.regs, flag)
        )
    native = replay(analysis, analysis.witness(state))
    assert native["matched"], native["errors"]
    assert native["registers"]["es"] == 0x2000


def test_machine_claims_observe_the_implicit_es_change_and_both_reads(tmp_path):
    binary, _, spec = machine(
        tmp_path,
        LES,
        memory=[POINTER],
        claims=[
            {"kind": "preserved", "register": "es"},
            {"kind": "no_read", "instruction": 0x11000},
        ],
    )
    for claim in query(binary, spec)["claims"]:
        assert claim["status"] == "REFUTED" and claim["replay"]["matched"]
        assert [e["address"] for e in claim["replay"]["events"]] == [0x40200, 0x40202]


def test_bounded_symbolic_offset_keeps_both_possible_reads(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        LES + "268b17",
        memory=[
            {"address": 0x40200, "symbolic": True, "size": 2, "min": 0x20, "max": 0x21},
            {
                "address": 0x40202,
                "symbolic": True,
                "size": 2,
                "min": 0x2000,
                "max": 0x2000,
            },
            {"address": 0x20020, "hex": "112233"},
        ],
    )
    result, _ = complete(execution)
    ((_, state, _, _),) = execution.finished
    assert set(state.solver.eval_upto(state.regs.bx, 3)) == {0x20, 0x21}
    assert set(state.solver.eval_upto(state.regs.dx, 3)) == {0x2211, 0x3322}
    for at in [0x20020, 0x20022]:
        hit = ask(result, {"kind": "access", "access": "read", "range": [at, 1]})
        assert hit["status"] == "ESTABLISHED"


@pytest.mark.parametrize(
    "raw",
    [
        "c4",
        "c41e00",
        "c4c0",
        "66c41e0002",
        "67c41e",
        "f0c41f",
        "f2c41f",
        "f3c41f",
        "64c41f",
        "65c41f",
        "262ec41f",
        "2626c41f",
        "c51f",
    ],
)
def test_unqualified_encoding_cannot_retire(tmp_path, raw):
    execution, _, _ = fixture(tmp_path, raw, registers={"bx": 0x200}, memory=[POINTER])
    result = report(execution.run())
    (p,) = result["paths"]
    assert result["status"] == "INCONCLUSIVE" and p["outcome"] == "unsupported"
    assert p["depth"] == 0 and not p["events"]


@pytest.mark.parametrize(
    "memory",
    [
        [],
        [dict(POINTER, hex="2000")],
        [dict(POINTER, hex="200000")],
        [
            dict(POINTER, hex="2000"),
            {"address": 0x40202, "hex": "0020", "permissions": "w"},
        ],
        [
            dict(POINTER, hex="2000"),
            {
                "address": 0x40202,
                "symbolic": True,
                "size": 2,
                "min": 0x2000,
                "max": 0x2001,
            },
        ],
    ],
)
def test_incomplete_unreadable_or_ambiguous_pointer_is_atomic(tmp_path, memory):
    execution, _, _ = fixture(tmp_path, LES, registers={"bx": 0x1234}, memory=memory)
    result = report(execution.run())
    (p,) = result["paths"]
    assert result["status"] == "INCONCLUSIVE" and p["outcome"] == "unsupported"
    assert p["stop"] == 0x11000 and not p["trace"] and not p["events"]
    assert (p["registers"]["bx"], p["registers"]["es"]) == (0x1234, 0xA000)
    if memory and memory[-1].get("symbolic"):
        assert "unique ES" in p["reason"]
    else:
        assert "read permission/mapping violation" in p["reason"]


def test_pointer_must_fit_even_if_only_one_address_would_cross(tmp_path):
    execution, _, _ = fixture(
        tmp_path,
        "c41f",
        registers={"bx": {"symbolic": True, "min": 0xFFFC, "max": 0xFFFD}},
        memory=[{"address": 0x4FFFC, "hex": "2000002000"}],
    )
    p = report(execution.run())["paths"][0]
    assert p["outcome"] == "unsupported" and "segment limit" in p["reason"]
    assert not p["events"]


def test_event_limit_keeps_whole_instruction_for_resume(tmp_path):
    execution, _, _ = fixture(tmp_path, ROUND_TRIP, memory=RAM, limits={"events": 2})
    partial = report(execution.run())
    (p,) = partial["paths"]
    assert p["outcome"] == "pending" and p["depth"] == 0 and not p["events"]
    checkpoint = tmp_path / "les.bq"
    save(execution, checkpoint, partial)
    resumed = restore(checkpoint)
    resumed.config["limits"]["events"] = 7
    _, p = complete(resumed)
    assert p["depth"] == 3 and len(p["events"]) == 4


def test_bounded_source_preserves_both_addresses_and_rejects_missing_byte(tmp_path):
    # The two overlapping pointers have the same ES, but different offsets.
    options = {"registers": {"bx": {"symbolic": True, "min": 0x200, "max": 0x201}}}
    memory = [{"address": 0x40200, "hex": "1122202020"}]
    execution, _, _ = fixture(tmp_path, "c41f", memory=memory, **options)
    result, _ = complete(execution)
    ((_, state, _, _),) = execution.finished
    assert set(state.solver.eval_upto(state.regs.bx, 3)) == {0x2211, 0x2022}
    for at in [0x40200, 0x40204]:
        question = {"kind": "access", "access": "read", "range": [at, 1]}
        assert ask(result, question)["status"] == "ESTABLISHED"
        assert ask(result, dict(question, expect="always"))["status"] == "REFUTED"

    limited, _, _ = fixture(
        tmp_path, "c41f", memory=memory, limits={"addresses": 1}, **options
    )
    path = report(limited.run())["paths"][0]
    assert path["outcome"] == "pending" and "enumeration limit" in path["reason"]
    assert not path["events"]
    partial, _, _ = fixture(
        tmp_path, "c41f", memory=[{"address": 0x40200, "hex": "11222020"}], **options
    )
    path = report(partial.run())["paths"][0]
    assert path["outcome"] == "unsupported" and not path["events"]


def test_segment_may_be_fixed_by_a_preceding_branch(tmp_path):
    # CMP byte [0203],20h / JNE done / LES BX,[0200]
    execution, _, _ = fixture(
        tmp_path,
        "803e0302207504" + LES,
        memory=[
            {"address": 0x40200, "hex": "200000"},
            {"address": 0x40203, "symbolic": True, "size": 1, "min": 0x20, "max": 0x21},
        ],
    )
    result = report(execution.run())
    assert result["complete"] and len(result["paths"]) == 2
    assert {(p["depth"], p["registers"]["es"]) for p in result["paths"]} == {
        (2, 0xA000),
        (3, 0x2000),
    }
    assert all(p["replay"]["matched"] for p in result["paths"])


def test_partial_pointer_write_supplies_only_one_byte(tmp_path):
    # Modify just the high byte of the segment before loading the pointer.
    execution, _, _ = fixture(
        tmp_path, "c606030220" + LES, memory=[dict(POINTER, hex="20000010")]
    )
    result, path = complete(execution)
    assert path["registers"]["es"] == 0x2000
    last = ask(result, {"kind": "last-write", "path": "p0", "event": "m2"})
    assert [b["writers"][0]["writer"] for b in last["matches"][0]["bytes"]] == [
        "initial",
        "m0",
    ]


def test_undefined_processor_bit_cannot_become_a_pointer(tmp_path):
    # XOR leaves AF undefined. PUSHF puts that bit in the offset at SS:7FFE.
    execution, _, _ = fixture(
        tmp_path, "31c09c36c41efe7f", memory=[{"address": 0x77FFE, "hex": "00000020"}]
    )
    p = report(execution.run())["paths"][0]
    assert p["depth"] == 2 and p["outcome"] == "unsupported"
    assert "Undefined processor bit (AF)" in p["reason"]


def test_later_es_access_still_requires_a_mapping(tmp_path):
    execution, _, _ = fixture(tmp_path, ROUND_TRIP, memory=[POINTER])
    p = report(execution.run())["paths"][0]
    assert p["outcome"] == "unsupported" and p["depth"] == 1
    assert "write permission/mapping violation at 0x20020" in p["reason"]
    assert len(p["events"]) == 2


def test_machine_no_proof_from_missing_segment_word(tmp_path):
    binary, _, spec = machine(
        tmp_path,
        LES,
        memory=[dict(POINTER, hex="2000")],
        claims=[{"kind": "preserved", "register": "es"}],
    )
    result = query(binary, spec)
    assert result["issues"] and result["claims"][0]["status"] == "INCONCLUSIVE"


def test_layout_cannot_silently_change_es(tmp_path):
    binary, _, spec = machine(tmp_path, LES, memory=[POINTER])
    comparison = {
        "schema": 1,
        "relation": {
            "regions": [{"name": "ptr", "left": 0x40200, "right": 0x40200, "size": 4}]
        },
    }
    result = compare(binary, binary, spec, spec, ["bx"], comparison=comparison)
    assert result["status"] == "INCONCLUSIVE"
    assert "unchanged segment" in str(result["left"]["issues"])
