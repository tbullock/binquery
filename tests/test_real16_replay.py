"""Native replay at real-mode return boundaries near the end of a page."""

import pytest
from test_binquery import fixture

from binquery.engine import Analysis
from binquery.replay import replay


@pytest.mark.parametrize("offset", [0xFF00, 0xFFF0, 0xFFFF])
def test_ret_stops_before_the_first_boundary_instruction(tmp_path, offset):
    stop = 0x10000 + offset
    binary, _, spec = fixture(
        tmp_path,
        "c3",
        stops=[{"address": stop, "kind": "return"}],
        memory=[
            {"address": 0x78000, "hex": offset.to_bytes(2, "little").hex()},
            {"address": stop, "hex": "40"},  # INC AX must never execute.
        ],
    )
    analysis = Analysis(binary, spec).explore()
    assert not analysis.issues and len(analysis.leaves) == 1
    witness = analysis.witness(analysis.leaves[0])
    result = replay(analysis, witness)
    assert result["matched"], result["errors"]
    assert result["path"] == [0x11000] and result["stop"] == [stop]
    assert result["registers"]["ax"] == witness["registers"]["ax"]
    assert result["registers"]["sp"] == 0x8002
    assert len(result["events"]) == 1 and result["events"][0]["address"] == 0x78000


def test_stop_guard_does_not_authorize_reading_undeclared_data(tmp_path):
    binary, _, spec = fixture(
        tmp_path,
        "8b07c3",  # MOV AX,[BX] then RET
        stops=[{"address": 0x1FFF0, "kind": "return"}],
        memory=[{"address": 0x78000, "hex": "f0ff"}],
    )
    spec["registers"].update(ds=0x2000, bx=0)
    analysis = Analysis(binary, spec)
    # An incorrect witness claims the guard page supplies a valid word.
    witness = analysis.witness(analysis.initial)
    witness["expected"].update(path=[0x11000, 0x11002], stop=0x1FFF0)
    result = replay(analysis, witness)
    assert not result["matched"]
    assert "Native read of undeclared initial memory: 0x20000" in result["errors"]
