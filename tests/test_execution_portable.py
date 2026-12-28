import json
from types import SimpleNamespace

import pytest

from binquery.execution_cli import run
from binquery.execution_queries import ask, graph
from binquery.execution_report import report
from binquery.execution_store import (
    read_report,
    restore,
    save,
    validate_inputs,
    validate_resume,
)
from binquery.model import Invalid
from test_execution import fixture


def test_portable_json_and_local_checkpoint_agree(tmp_path):
    e, binary, _ = fixture(
        tmp_path, "c606000201a00002", memory=[{"address": 0x40200, "hex": "00"}]
    )
    checkpoint = tmp_path / "run.bq"
    saved = save(e.run(), checkpoint, report(e))
    portable = tmp_path / "result.json"
    portable.write_text(json.dumps(saved))
    q = {"kind": "access", "access": "read", "range": [0x40200, 1]}
    assert read_report(portable) == read_report(checkpoint)
    answers = [ask(read_report(p), q) for p in (portable, checkpoint)]
    for key in ("status", "matches", "question", "complete_for_question"):
        assert answers[0][key] == answers[1][key]
    assert all(w["replay"]["matched"] for a in answers for w in a["witnesses"])
    assert graph(read_report(portable), "memory") == graph(
        read_report(checkpoint), "memory"
    )
    validate_inputs(saved)
    with pytest.raises(Invalid, match="local .bq"):
        restore(portable)
    with pytest.raises(Invalid, match="local .bq"):
        run(
            SimpleNamespace(
                command="analyze",
                resume=str(portable),
                binary=None,
                contract=None,
                save=None,
            )
        )
    binary.write_bytes(b"changed")
    with pytest.raises(Invalid, match="input changed"):
        validate_inputs(saved)
    assert read_report(portable)["complete"]


def test_file_check_does_not_claim_resume_compatibility(tmp_path, monkeypatch):
    import binquery.execution_store as store

    e, _, _ = fixture(tmp_path, "90")
    checkpoint = tmp_path / "run.bq"
    saved = save(e.run(), checkpoint, report(e))
    monkeypatch.setattr(store, "versions", lambda: {"changed": True})
    args = SimpleNamespace(
        command="report",
        analysis=str(checkpoint),
        check_inputs=True,
        check_resume=False,
    )
    assert run(args)["complete"]
    args.check_resume = True
    with pytest.raises(Invalid, match="versions"):
        run(args)
    with pytest.raises(Invalid, match="versions"):
        validate_resume(checkpoint, saved)


@pytest.mark.parametrize(
    "value",
    [
        {},
        [],
        {"schema": 2, "operation": "trace-query"},
        {"schema": 2, "operation": "analysis", "paths": "bad"},
    ],
)
def test_invalid_portable_report(tmp_path, value):
    p = tmp_path / "result.json"
    p.write_text(json.dumps(value))
    with pytest.raises(Invalid):
        read_report(p)
