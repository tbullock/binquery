"""Contracts small enough to check each displayed byte and answer by hand."""

import hashlib
import json

import pytest
from test_execution import fixture

from binquery.cli import main, parser, result_for
from binquery.execution_queries import ask
from binquery.execution_report import report
from binquery.execution_store import read_report
from binquery.model import Invalid
from binquery.presentation import load_result, summarize

STORES = "c70600020000c70600023412c70600020000a10002"
WATCH = {"kind": "access", "range": [0x40201, 1], "access": "write"}


def saved(tmp_path, code=STORES, **kwargs):
    e, _, _ = fixture(
        tmp_path, code, memory=[{"address": 0x40200, "hex": "0000"}], **kwargs
    )
    return report(e.run())


def brief(r, **options):
    view = summarize(r, **options)
    assert view["operation"] == "summary"
    assert len(view["lines"]) <= 8
    assert (
        len(json.dumps(view, ensure_ascii=False, separators=(",", ":")).encode()) < 2048
    )
    assert len(("\n".join(view["lines"]) + "\n").encode()) <= 2048
    return view


def run(*args):
    return result_for(parser().parse_args(list(map(str, args))), bounded=True)


@pytest.mark.parametrize(
    "option,arg",
    [
        ("--kind", "flow"),
        ("--site", "0"),
        ("--to", "0"),
        ("--expect", "possible"),
        ("--event", "x1"),
        ("--questions", "q.json"),
        ("--source", "0"),
        ("--value", "0"),
    ],
)
def test_machine_query_never_runs_a_different_question(option, arg):
    r = run("query", "file", "--contract", "model", option, arg)
    assert r["status"] == "INVALID"
    assert "--analysis" in r["reason"] and option in r["reason"]


def test_stores_and_changes(tmp_path):
    result = saved(tmp_path)
    output = brief(result)
    assert output["path"]["last_event"]["id"] == "m3"
    assert output["path"]["last_write"]["id"] == "m2"
    assert "last write m2" in output["lines"][2]
    assert "final m3 read" in output["lines"][2]
    r = ask(result, WATCH)
    v = brief(r)
    assert v["counts"] == {"matches": 3, "stores": 3, "changed": 2, "unknown_change": 0}
    assert [e["overlap"]["after"] for e in v["events"]] == [0, 0x12, 0]
    assert v["events"][1]["value"] == 0x1234
    assert v["events"][1]["size"] == 2
    assert v["events"][1]["address"] == 0x40200
    assert v["events"][1]["overlap"]["size"] == 1
    assert v["complete_for_question"] and v["witness"]["replay_matched"]
    assert "witnesses" in r and "witnesses" not in v
    only = brief(ask(result, dict(WATCH, path="p0", event="m2")))
    assert only["events"][0]["overlap"]["before"] == 0x12
    assert only["question"]["path"] == "p0"


def test_same_value_byte_still_supplies_read(tmp_path):
    result = saved(tmp_path, "c70600023412c606010212a10002")
    v = brief(ask(result, WATCH))
    assert v["counts"]["stores"] == 2 and v["counts"]["changed"] == 1
    read = brief(ask(result, {"kind": "last-write", "site": 0x1100B}))
    assert [b["writers"] for b in read["events"][0]["bytes"]] == [["m0"], ["m1"]]


def test_two_paths_reuse_event_numbers(tmp_path):
    result = saved(
        tmp_path,
        "85c07408c70600021111eb06c70600022222a10002",
        registers={"ax": {"symbolic": True, "min": 0, "max": 1}},
    )
    for q, event in [(WATCH, "m0"), ({"kind": "last-write", "site": 0x11012}, "m1")]:
        v = brief(ask(result, q))
        assert {(e["path"], e["id"], e["value"]) for e in v["events"]} == {
            ("p0", event, 0x2222),
            ("p1", event, 0x1111),
        }
        for path in ["p0", "p1"]:
            assert f"{path}:{event}" in "\n".join(v["lines"])
        assert v["witness"]["path"] in {"p0", "p1"}


def test_unknown_alias_invalidates_watched_byte(tmp_path):
    r = saved(
        tmp_path,
        "c60701c606010212",
        registers={"bx": {"symbolic": True, "min": 0x200, "max": 0x201}},
    )
    v = brief(ask(r, WATCH))
    assert v["counts"]["unknown_change"] == 2
    assert v["events"][1]["overlap"]["before"] is None


def test_query_pending_and_complete_within_prefix(tmp_path):
    r = saved(tmp_path, limits={"steps": 2})
    watch = dict(WATCH, access="read")
    a = brief(ask(r, watch))
    assert a["status"] == "INCONCLUSIVE"
    assert a["blocker"]["stop"] == 0x1100C
    assert "--steps above 2" in a["blocker"]["reason"]
    b = brief(ask(r, dict(watch, within_steps=2)))
    assert b["status"] == "REFUTED"
    assert "blocker" not in b


def test_repeated_matches_and_saved_pages(tmp_path):
    r = saved(tmp_path, "b91000a30002e2fba10002")
    answer = ask(r, WATCH)
    v = brief(answer)
    assert v["counts"]["stores"] == 16 and v["counts"]["changed"] == 0
    assert v["omitted_matches"] == 13 and v["next_page"] == 2
    filename = tmp_path / "out.json"
    filename.write_text(json.dumps(answer))
    page = brief(load_result(filename, page=2), page=2)
    assert page["events"][0]["id"] == "m3"
    assert page["receipt_sha256"] == brief(load_result(filename))["receipt_sha256"]
    with pytest.raises(Invalid, match="Page"):
        load_result(filename, page=7)
    assert any("m15 at" in s for s in summarize(answer, full=True)["lines"])


def test_flow_has_instruction_hex_not_writers(tmp_path):
    r = saved(tmp_path, "90")
    a = ask(r, {"kind": "flow", "to": 0x11001})
    assert "0x11000 fallthrough -> 0x11001" in "\n".join(brief(a)["lines"])
    assert summarize(a, full=True)["lines"]


def test_limit_controls_one_shot_and_saved(tmp_path):
    _, binary, contract = fixture(tmp_path, "90")
    args = ["analyze", binary, "--contract", contract]
    check = tmp_path / "run.bq"
    r = run(*args, "--seconds", "4", "--events", "1", "--steps", "1")
    assert r["complete"] and r["limits"]["events"] == 1
    assert not list(tmp_path.glob("*.bq"))
    assert "checkpoint_bytes" not in r["metrics"]
    assert run(*args, "--steps", "0", "--save", check)["status"] == "INVALID"
    assert not check.exists()
    a = run(*args, "--save", check, "--events", "32")
    assert a["complete"] and read_report(check)["complete"]
    low = run("analyze", "--resume", check, "--events", "16")
    assert (
        low["status"] == "INVALID" and "16" in low["reason"] and "32" in low["reason"]
    )
    out = tmp_path / "brief.json"
    out.write_text(json.dumps(brief(a)))
    with pytest.raises(Invalid):
        read_report(out)


def test_one_shot_questions_and_batch_priority(tmp_path):
    _, binary, model = fixture(tmp_path, "90")
    questions = tmp_path / "questions.json"
    questions.write_text(
        json.dumps(
            [{"kind": "flow", "to": 0x11001}] * 8
            + [{"kind": "flow", "to": 0x11001, "expect": "never"}]
        )
    )
    r = run("analyze", binary, "--contract", model, "--questions", questions)
    assert r["status"] == "REFUTED"
    v = brief(r)
    assert v["answer_index"] == 8 and v["question"]["expect"] == "never"
    assert v["batch_counts"] == {"ESTABLISHED": 8, "REFUTED": 1}
    assert v["counts"] == {"matches": 1}
    assert not list(tmp_path.glob("*.bq"))


def test_bad_model_and_failed_instruction(tmp_path):
    _, binary, contract = fixture(
        tmp_path, "0000", registers={"bx": {"symbolic": True}}
    )
    result = run("analyze", binary, "--contract", contract, "--addresses", "1")
    assert result["status"] == "INCONCLUSIVE"
    reason = result["paths"][0]["reason"]
    for part in ("0x11000", "add", "0000", "file offset 0x0"):
        assert part in reason
    assert "schema 1" in run("query", binary, "--contract", contract)["reason"]
    contract.write_text('{"schema":1}')
    assert "schema 2" in run("analyze", binary, "--contract", contract)["reason"]


def test_cli_preserves_exit_and_explicit_exports(tmp_path, capsys):
    result = saved(tmp_path)
    path = tmp_path / "case.json"
    path.write_text(json.dumps(result))
    args = [
        "query",
        "--analysis",
        str(path),
        "--kind",
        "access",
        "--range",
        "0x40201:1",
        "--access",
        "write",
        "--expect",
        "never",
    ]
    for flags in ([], ["--full"], ["--json", "--summary"], ["--json"]):
        assert main(args + flags) == 1
        text = capsys.readouterr().out
        if "--summary" in flags:
            assert (
                len(text.encode()) <= 2048 and json.loads(text)["status"] == "REFUTED"
            )
        elif "--json" in flags:
            assert json.loads(text)["witnesses"][0]["trace"]
        else:
            assert "p0:m1" in text and "0x1234" in text
    path.write_text(json.dumps(dict(result, paths=[{}])))
    assert main(["summarize", str(path)]) == 3


def test_utf8_budget_and_expansion(tmp_path):
    r = saved(tmp_path)
    r["paths"][0]["entry"]["name"] = "廣" * 4096
    v = brief(r)
    assert v["status"] == "COMPLETE"
    inspect = {
        "operation": "inspect",
        "architecture": "AMD64",
        "status": "INSPECTED",
        "address": 10,
        "decoded_bytes": 100,
        "selected_size": 100,
        "instructions": [
            {"address": 10 + i, "instruction": "廣" * 200, "bytes": "90"}
            for i in range(100)
        ],
    }
    assert brief(inspect)["omitted_lines"]
    assert len(summarize(inspect, full=True)["lines"]) == 101


def test_direct_pages_and_units(tmp_path, capsys):
    r = saved(tmp_path, "b91000a30002e2fba10002")
    path = tmp_path / "loop.json"
    path.write_text(json.dumps(r))
    args = [
        "query",
        "--analysis",
        str(path),
        "--kind",
        "access",
        "--range",
        "0x40200:2",
        "--access",
        "write",
        "--page",
        "6",
        "--summary",
        "--json",
    ]
    assert main(args) == 0
    v = json.loads(capsys.readouterr().out)
    assert v["events"][0]["id"] == "m15" and "next_page" not in v
    assert main(args[:-3] + ["7"]) == 3
    result = saved(tmp_path)
    event = brief(ask(result, dict(WATCH, range=[0x40200, 2], path="p0", event="m1")))
    assert event["counts"]["changed"] == 1
    assert event["events"][0]["overlap"]["after"] == 0x1234
    assert "changed watched bytes" not in str(event)


def test_compare_observation_scope(tmp_path):
    from test_comparison import bundle
    from test_comparison import run as compare

    pair = bundle(tmp_path)
    layout = brief(compare(pair))
    obs = layout["observables"]
    assert obs["pointers"] and obs["final_memory"] and not obs["ordered_memory_effects"]
    diff = brief(compare(pair, effects=True))
    assert diff["observables"]["ordered_memory_effects"]
    assert diff["status"] == "DIFFERENT" and "difference" in diff


def test_summarize_is_a_reader(tmp_path, capsys):
    path = tmp_path / "incomplete.json"
    path.write_text(json.dumps(saved(tmp_path, limits={"steps": 2})))
    assert main(["summarize", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "INCONCLUSIVE"
    path.write_text('{"status":"UNSUPPORTED","reason":"missing device"}')
    assert main(["summarize", str(path)]) == 0
    path.write_text("not json")
    assert main(["summarize", str(path)]) == 3


def test_trace_discovery_and_last_write_hint(tmp_path, capsys):
    assert main(["example"]) == 0
    assert "--kind analysis" in capsys.readouterr().out
    assert main(["schema"]) == 0
    assert "--kind analysis" in capsys.readouterr().out
    with pytest.raises(Invalid, match="--access read"):
        ask(saved(tmp_path), {"kind": "last-write", "range": "0x40200:1"})
    assert (
        run("query", "file", "--contract", "model", "--analysis", "")["status"]
        == "INVALID"
    )


def test_saved_batch_selection(tmp_path, capsys):
    _, binary, model = fixture(
        tmp_path,
        "c70600023412c606010212a10002",
        memory=[{"address": 0x40200, "hex": "0000"}],
    )
    questions = tmp_path / "questions.json"
    questions.write_text(
        json.dumps(
            [
                WATCH,
                dict(WATCH, access="read", range=[0x40200, 2]),
                dict(WATCH, range=[0x40204, 1]),
            ]
        )
    )
    batch = run("analyze", binary, "--contract", model, "--questions", questions)
    path = tmp_path / "batch.json"
    raw = (json.dumps(batch, indent=2) + "\n").encode()
    path.write_bytes(raw)
    args = ["summarize", str(path), "--json"]
    assert main(args) == 0
    default = json.loads(capsys.readouterr().out)
    assert default["answer_index"] == 2
    assert default["status"] == default["answer_status"] == "REFUTED"
    assert default["counts"]["stores"] == 0
    assert main(args + ["--answer", "0", "--page", "1"]) == 0
    text = capsys.readouterr().out
    assert len(text.encode()) <= 2048
    view = json.loads(text)
    for item in (default, view):
        assert item["batch_status"] == "REFUTED"
        assert item["batch_counts"] == {"ESTABLISHED": 2, "REFUTED": 1}
        assert item["answer_count"] == 3
        assert item["receipt_sha256"] == hashlib.sha256(raw).hexdigest()
    assert view["status"] == view["answer_status"] == "ESTABLISHED"
    assert view["answer_index"] == 0
    assert view["counts"] == {
        "matches": 2,
        "stores": 2,
        "changed": 1,
        "unknown_change": 0,
    }
    assert [e["id"] for e in view["events"]] == ["m0", "m1"]
    assert len(view["lines"]) <= 8 and view["lines"][0].startswith("[0] ESTABLISHED")
    assert main(["summarize", str(path), "--answer", "1", "--full"]) == 0
    assert capsys.readouterr().out.startswith("[1] ESTABLISHED")
    for flags in (
        ["--answer", "-1"],
        ["--answer", "3"],
        ["--page", "2"],
        ["--answer", "1", "--page", "2"],
    ):
        assert main(args + flags) == 3
        assert json.loads(capsys.readouterr().out)["status"] == "INVALID"
    assert path.read_bytes() == raw


def test_saved_batch_pages(tmp_path, capsys):
    report = saved(tmp_path, "b91000a30002e2fba10002")
    answer = ask(report, WATCH)
    path = tmp_path / "batch.json"
    path.write_text(
        json.dumps(
            {
                "operation": "trace-queries",
                "answers": [answer],
                "status": answer["status"],
            }
        )
    )
    assert "--answer 0 --page 2" in "\n".join(brief(load_result(path))["lines"])
    ids = []
    expected = hashlib.sha256(path.read_bytes()).hexdigest()
    for page in range(1, 7):
        assert (
            main(
                ["summarize", str(path), "--answer", "0", "--page", str(page), "--json"]
            )
            == 0
        )
        text = capsys.readouterr().out
        v = json.loads(text)
        assert len(text.encode()) <= 2048 and v["receipt_sha256"] == expected
        assert v["counts"]["matches"] == 16
        assert v.get("next_page") == (page + 1 if page < 6 else None)
        ids.extend(e["id"] for e in v["events"])
    assert ids == [f"m{i}" for i in range(16)]
    path.write_text(json.dumps(answer))
    with pytest.raises(Invalid, match="--answer"):
        load_result(path, answer=0)
