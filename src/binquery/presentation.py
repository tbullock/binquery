"""Short terminal reports and a compact JSON view of the same result.

Keep presentation independent of the engine. Existing receipts can be read on
a different host, without a solver session or the original executable.
"""

import json
import sys
from collections import Counter
from pathlib import Path

from .model import Invalid, digest


def load_result(filename, *, page=1, full=False, answer=None):
    raw = sys.stdin.buffer.read() if filename == "-" else Path(filename).read_bytes()
    result = json.loads(raw)
    operations = {
        "analysis",
        "trace-query",
        "trace-queries",
        "query",
        "targets",
        "inspect",
        "compare",
        "replay",
        "schema",
        "example",
        "graph",
    }
    if not isinstance(result, dict) or (
        result.get("operation") not in operations
        and not (isinstance(result.get("reason"), str) and "status" in result)
    ):
        raise Invalid("Expected a binquery --json result. Use report for .bq files")
    try:
        if not isinstance(result.get("status"), str) and not (
            result.get("operation") == "query" and result.get("claims")
        ):
            raise Invalid("Expected a result status or machine query claims")
        if "claims" in result and result.get("operation") != "query":
            raise Invalid("Unexpected claims on a non-query result")
        if not isinstance(result.get("claims", []), list):
            raise Invalid("Expected a list of claims")
        batch = result.get("operation") == "trace-queries"
        if answer is not None and not batch:
            raise Invalid("--answer needs a saved batch of trace questions")
        if batch:
            rows = result["answers"]
            if not isinstance(rows, list) or not rows:
                raise Invalid("Expected a nonempty list of trace answers")
            if answer is not None and not 0 <= answer < len(rows):
                raise Invalid(f"--answer must be between 0 and {len(rows) - 1}")
            result["_selection"] = answer
        if page < 1:
            raise Invalid("Page numbers start at 1")
        if page != 1 and (
            full or (result.get("operation") != "trace-query" and answer is None)
        ):
            raise Invalid(
                "Use --page with one trace query or select --answer in a batch, without --full"
            )
        if result.get("operation") == "analysis":
            from .execution_store import validate_report

            validate_report(result)
        if batch or result.get("operation") == "trace-query":
            result["_receipt"] = digest(raw)
        summarize(result, page=page, full=full)
        result["_formatted"] = True
    except (ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
        raise Invalid(f"Malformed binquery result ({exc})") from exc
    return result


def short(value, limit=160):
    # Keep caller-supplied names, paths and symbolic expressions on one line.
    text = " ".join(str(value).split())
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def value(v):
    if isinstance(v, dict):
        return short(v.get("text", v.get("symbol", "?")), 48)
    return hex(v) if isinstance(v, int) else str(v)


def replay(row):
    if row.get("matched") is False:
        return "replay FAILED " + short(row.get("errors") or row.get("reason", ""), 65)
    if row.get("matched"):
        return "replay matched"
    return "replay " + row.get("status", "unavailable")


def question(q):
    fields = [q["expect"], q["kind"]]
    for key in (
        "access",
        "effect",
        "range",
        "source",
        "value",
        "site",
        "to",
        "entry",
        "path",
        "event",
        "within_steps",
    ):
        if key not in q:
            continue
        v = q[key]
        if key == "range":
            fields.append(f"{v[0]:#x}:{v[1]}")
        elif key in {"access", "effect"}:
            fields.append(v)
        elif key == "within_steps":
            fields.append(f"within {v} steps")
        else:
            fields.append(f"{key}={value(v)}")
    return " ".join(fields)


def event_text(e):
    parts = [e["id"], f"at {e['instruction']:#x}", e.get("kind", "read")]
    if "address" in e:
        parts.append(f"[{value(e['address'])}:{e['size']}] = {value(e['value'])}")
    if "overlap" in e:
        w = e["overlap"]
        before = value(w["before"]) if w["before"] is not None else "?"
        after = value(w["after"]) if w["after"] is not None else "?"
        parts.append(f"watched [{w['address']:#x}:{w['size']}] {before} -> {after}")
    if "target" in e:
        parts.append(f"-> {e['target']:#x}")
    if "changed_offsets" in e:
        parts.append("changed offsets " + str(e["changed_offsets"]))
    return " ".join(parts)


def entry_point(p):
    return f"{p['id']} {short(p['entry']['name'], 32)}"


def priority(pair):
    index, row = pair
    return (
        {"INCONCLUSIVE": 0, "REFUTED": 1, "UNSUPPORTED": 2}.get(row["status"], 3),
        index,
    )


def status_of(result):
    if result.get("claims"):
        return min(enumerate(result["claims"]), key=priority)[1]["status"]
    return result["status"]


class Report:
    """Show a few representative rows and make omissions explicit."""

    def __init__(self, result, full, page):
        self.page = page
        self.full = full
        self.lines = []
        self.result = result
        self.data = {
            "operation": "summary",
            "result_operation": result.get("operation"),
            "status": status_of(result),
            "lines": self.lines,
        }
        for key in (
            "complete",
            "complete_for_question",
            "replay_failed",
            "domain_exhausted",
        ):
            if key in result:
                self.data[key] = result[key]

    def line(self, text, indent=0):
        clean = short(text, 1000000 if self.full else 172)
        self.lines.append(" " * indent + clean)

    def sample(self, rows, count, label):
        if self.full or len(rows) <= count:
            yield from rows
        else:
            yield from rows[:count]
            self.line(f"... {len(rows) - count} more {label} (--full)", 2)

    def issues(self, result, side=""):
        issues = result.get("issues", [])
        for row in self.sample(issues, 2, "issues"):
            self.line(side + row.get("reason", str(row)))

    def analysis(self):
        r = self.result
        m = r["metrics"]
        paths = r["paths"]
        self.data["counts"] = {
            k: m[k]
            for k in (
                "pending_paths",
                "terminal_paths",
                "symbolic_steps",
                "replays",
                "replay_failures",
            )
        }
        if "checkpoint_bytes" in m:
            self.data["engine_state_bytes"] = m["checkpoint_bytes"]
        self.line(
            f"{r['status']}  {len(paths)} paths, {m['pending_paths']} pending, "
            f"{m['symbolic_steps']} steps, {m['replays']} replays, "
            f"{m['replay_failures']} failed"
        )
        # Prefer different outcomes to multiple visits to one stop.
        if not self.full:
            groups = {}
            duplicates = []
            for p in paths:
                key = (
                    p["outcome"],
                    p["stop"],
                    p.get("replay", {}).get("matched"),
                    p["entry"]["name"],
                )
                if key in groups:
                    duplicates.append(p)
                else:
                    groups[key] = p
            paths = (
                sorted(
                    groups.values(),
                    key=lambda p: (
                        p.get("replay", {}).get("matched") is not False,
                        p["outcome"] in {"stop", "cycle"},
                    ),
                )
                + duplicates
            )
        for p in self.sample(paths, 3, "paths"):
            why = p["reason"]
            if p["outcome"] == "pending" and why == "instruction limit":
                why += f" (raise --steps above {p['depth']})"
            self.line(
                f"{entry_point(p)} {p['outcome']} at {p['stop']:#x} "
                f"after {p['depth']} steps, {why}"
            )
            if "path" not in self.data:
                self.data["path"] = {
                    "id": p["id"],
                    "outcome": p["outcome"],
                    "stop": p["stop"],
                    "depth": p["depth"],
                    "reason": short(why, 118),
                    "replay_matched": p.get("replay", {}).get("matched"),
                }
            if "replay" in p and not p["replay"].get("matched"):
                self.line(replay(p["replay"]), 2)
            events = p["events"]
            if events:
                last = next(
                    (e for e in reversed(events) if e["kind"] == "write"), events[-1]
                )
                label = "last write" if last["kind"] == "write" else "last read"
                detail = f"{len(events)} memory event{'s' if len(events) != 1 else ''}, {label} {event_text(last)}"
                if p["id"] == self.data["path"]["id"]:
                    self.data["path"]["last_event"] = event_fields(events[-1])
                    if last["kind"] == "write":
                        self.data["path"]["last_write"] = event_fields(last)
                if last is not events[-1]:
                    detail += f", final {events[-1]['id']} read at {events[-1]['instruction']:#x}"
                self.line(detail, 2)
            changes = [
                f"{name}={value(v)}"
                for name, v in p["registers"].items()
                if v != p["inputs"].get(name)
                and not (
                    isinstance(v, dict)
                    and isinstance(p["inputs"].get(name), dict)
                    and v.get("text") == p["inputs"][name].get("text")
                )
            ]
            if changes and (self.full or len(paths) <= 2):
                self.line("  ".join(changes), 2)
        if self.full and "checkpoint_bytes" in m:
            self.line(
                f"Serialized engine state before compression  {m['checkpoint_bytes']} bytes"
            )

    def trace(self, answer, prefix="", batch=False):
        q = answer["question"]
        matches = answer["matches"]
        n = len(matches)
        noun = "match" if n == 1 else "matches"
        self.line(f"{prefix}{answer['status']}  {question(q)}  ({n} {noun})")
        if not batch:
            self.data["question"] = q
            if "selected_paths" in answer:
                self.data["selected_paths"] = answer["selected_paths"]
            if "_receipt" in self.result:
                self.data["receipt_sha256"] = self.result["_receipt"]
        if answer.get("replay_failed"):
            self.line("Native replay failed", 2)
        blockers = answer.get("blockers", [])
        if blockers:
            b = blockers[0]
            if not batch:
                self.data["blocker"] = dict(b, reason=short(b["reason"], 128))
            self.line(f"{b['path']} at {b['stop']:#x}  {b['reason']}", 2)
        elif not answer["complete_for_question"]:
            self.line(
                "Selected paths unresolved. See the saved analysis for the stopping point",
                2,
            )
        witnesses = answer["witnesses"]
        if witnesses:
            w = witnesses[0]
            observed = "matches" if w["interaction"] else "avoids"
            native = w.get("replay", {})
            detail = f"{w['path']} {observed}, {replay(native)}"
            evidence = {
                "path": w["path"],
                "interaction": w["interaction"],
                "replay_matched": native.get("matched"),
            }
            if not w["interaction"] and w.get("trace"):
                last = w["trace"][-1]
                detail += f", ends at {last['instruction']:#x} -> {last['target']:#x}"
                evidence.update(instruction=last["instruction"], target=last["target"])
            if not batch:
                self.data["witness"] = evidence
                if len(witnesses) > 1:
                    self.data["replays"] = [
                        {
                            "path": row["path"],
                            "interaction": row["interaction"],
                            "matched": row.get("replay", {}).get("matched"),
                        }
                        for row in witnesses[:4]
                    ]
            self.line(detail, 2)
        if not batch and q["kind"] == "access" and q["access"] != "read":
            writes = [e for e in matches if e["kind"] == "write"]
            known = [
                o
                for e in writes
                if (o := e.get("overlap"))
                and o["before"] is not None
                and o["after"] is not None
            ]
            changes = sum(o["before"] != o["after"] for o in known)
            self.data["counts"].update(
                stores=len(writes),
                changed=changes,
                unknown_change=len(writes) - len(known),
            )
            if writes:
                self.line(
                    f"Stores {len(writes)}, changed the watched value {changes}, "
                    f"unknown {len(writes) - len(known)}",
                    2,
                )
        offset = (self.page - 1) * 3
        if offset < 0 or offset >= n and offset != 0:
            raise Invalid("Page outside the saved matches")
        rows = matches
        if not self.full:
            rows = matches[offset : offset + (1 if batch else 3)]
            if not batch:
                self.data.update(page=self.page, omitted_matches=n - len(rows))
                if offset + len(rows) < n:
                    self.data["next_page"] = self.page + 1
        for e in rows:
            if not batch:
                self.data.setdefault("events", []).append(event_fields(e))
            self.line(
                f"{e['path']}:{event_text(e)} ({short(e['entry']['name'], 32)})", 2
            )
            sources = e.get("bytes")
            if isinstance(sources, list):
                for b in self.sample(sources, 1 if batch else 4, "byte offsets"):
                    names = []
                    for writer in b["writers"]:
                        origin = writer["writer"]
                        if "instruction" in writer:
                            origin += f" at {writer['instruction']:#x}"
                        if "visit" in writer:
                            origin += " " + writer["visit"]
                        names.append(origin)
                    self.line(f"byte +{b['offset']} from " + ", ".join(names), 4)

        if not batch and self.data.get("next_page"):
            selector = ""
            if "answer_index" in self.data:
                if "_receipt" not in self.result:
                    self.line(
                        "For more matches save the batch with --json and use summarize",
                        2,
                    )
                    return
                selector = f"--answer {self.data['answer_index']} "
            self.line(
                f"{n - offset - len(rows)} more matches (--full or {selector}--page {self.page + 1})",
                2,
            )

    def batch(self):
        answers = self.result["answers"]
        verdicts = dict(Counter(a["status"] for a in answers))
        self.data.update(
            batch_status=self.result["status"],
            batch_counts=verdicts,
            answer_count=len(answers),
        )
        selected = self.result.get("_selection")
        if selected is None:
            counts = ", ".join(f"{n} {s}" for s, n in verdicts.items())
            self.line(f"{self.result['status']}  {len(answers)} questions, {counts}")
            rows = list(enumerate(answers))
            if not self.full:
                rows.sort(key=priority)
        else:
            self.data["status"] = answers[selected]["status"]
            rows = [(selected, answers[selected])]
        for i, answer in self.sample(rows, 3, "questions"):
            if "answer_index" not in self.data:
                self.data["answer_index"] = i
                self.data["answer_status"] = answer["status"]
                self.data["counts"] = {"matches": len(answer["matches"])}
                self.data["complete_for_question"] = answer["complete_for_question"]
                self.data["replay_failed"] = answer["replay_failed"]
                self.trace(answer, f"[{i}] ")
            else:
                self.trace(answer, f"[{i}] ", batch=True)

    def query(self):
        r = self.result
        self.data["counts"] = dict(Counter(a["status"] for a in r["claims"]))
        self.line(
            f"{self.data['status']}  {len(r['claims'])} claims, "
            f"{r['terminal_paths']} terminal paths, complete={r['complete']}"
        )
        self.issues(r)
        rows = list(enumerate(r["claims"]))
        if not self.full:
            rows.sort(key=priority)
        for i, a in self.sample(rows, 6, "claims"):
            claim = a["claim"]
            desc = claim["kind"]
            for key in ("register", "instruction", "value"):
                if key in claim:
                    desc += " " + value(claim[key])
            if claim.get("name"):
                desc += f" ({claim['name']})"
            self.line(f"[{i}] {a['status']}  {desc}")
            if "claim" not in self.data:
                self.data.update(claim_index=i, claim=claim)
                if a.get("reason"):
                    self.data["reason"] = short(a["reason"])
            if a.get("reason"):
                self.line(a["reason"], 2)
            if a.get("instruction_reached_on_examined_paths") is False:
                self.line("Instruction was never reached", 2)
            if "replay" in a:
                native = a["replay"]
                reg = claim.get("register")
                final = native.get("registers", {}) | native.get("flags", {})
                detail = replay(native)
                if reg in final:
                    start = a["witness"].get("registers", {}).get(reg)
                    before = f"{value(start)} -> " if start is not None else ""
                    detail += f", {reg} {before}{value(final[reg])}"
                self.line(detail, 2)

    def compare(self):
        r = self.result
        obs = r["observables"]
        self.data["observables"] = {
            "registers": obs["registers"][:16],
            "pointers": obs.get("pointers", [])[:3],
            "final_memory": obs.get("final_memory", [])[:3],
            "exit_kind": obs.get("exit_kind"),
            "ordered_memory_effects": obs["ordered_memory_effects"],
        }
        for field in ("registers", "pointers", "final_memory"):
            extra = len(obs.get(field, [])) - len(self.data["observables"][field])
            if extra > 0:
                self.data["observables"]["omitted_" + field] = extra
        self.line(f"{r['status']}  {r.get('pairs_examined', 0)} path pairs")
        for side in ("left", "right"):
            self.issues(r[side], side + " ")
        if "comparisons" not in r:
            # Releases before per-observable verdicts carry only a joint result.
            self.line("Observed registers  " + ", ".join(obs["registers"]))
            if obs.get("ordered_memory_effects"):
                self.line("Includes ordered memory accesses")
            if "replay" in r:
                self.line(
                    "  ".join(
                        f"{side} {replay(row)}" for side, row in r["replay"].items()
                    )
                )
            return
        comparisons = list(r["comparisons"].items())
        if not self.full:
            comparisons.sort(
                key=lambda pair: pair[1]["status"] == "EQUIVALENT_WITHIN_MODEL"
            )
        for key, item in comparisons:
            detail = key
            if key == "registers":
                detail += " " + ", ".join(obs[key])
            if key == "pointers":
                detail += " " + ", ".join(x["register"] for x in obs[key])
            self.line(f"{detail}  {item['status']}")
            self.data.setdefault("comparisons", {})[key] = item["status"]
            if "replay" in item:
                left, right = (item["replay"][k] for k in ("left", "right"))
                self.data.setdefault(
                    "replay", {"left": left["matched"], "right": right["matched"]}
                )
                self.line(f"left {replay(left)}, right {replay(right)}", 2)
                inputs = item["witness"]["left"]
                if (
                    key in {"registers", "final_memory"}
                    and "example_input" not in self.data
                ):
                    if key == "registers":
                        regs = inputs["registers"]
                        chosen = [
                            n for n in dict.fromkeys([*obs[key], *regs]) if n in regs
                        ][:5]
                        self.data["example_input"] = {k: regs[k] for k in chosen}
                        self.line(
                            "input "
                            + " ".join(f"{k}={value(regs[k])}" for k in chosen),
                            2,
                        )
                    elif inputs["memory"]:
                        self.data["example_input"] = [
                            {"address": m["address"], "hex_prefix": m["hex"][:32]}
                            for m in inputs["memory"][:2]
                        ]
                        self.line(
                            "input bytes "
                            + " ".join(
                                f"[{m['address']:#x}]={m['hex_prefix']}"
                                for m in self.data["example_input"]
                            ),
                            2,
                        )
                if key == "registers":
                    a, b = (
                        side["registers"] | side.get("flags", {})
                        for side in (left, right)
                    )
                    for name in obs[key]:
                        if a.get(name) != b.get(name):
                            self.data.setdefault(
                                "difference",
                                {
                                    "register": name,
                                    "left": a.get(name),
                                    "right": b.get(name),
                                },
                            )
                            break
                    self.line(
                        ", ".join(
                            f"{n} {value(a.get(n))} vs {value(b.get(n))}"
                            for n in obs[key]
                            if a.get(n) != b.get(n)
                        )
                        or "No native register difference",
                        2,
                    )
                if key == "pointers":
                    for pointer in obs[key]:
                        name = pointer["register"]
                        a, b = left["registers"][name], right["registers"][name]
                        self.line(f"{name} {value(a)} vs {value(b)}", 2)
                if key == "exit_kind":
                    self.line(f"stops {left['stop']} vs {right['stop']}", 2)
                if key == "ordered_memory_effects":
                    for index, (a, b) in enumerate(
                        zip(left["events"], right["events"])
                    ):

                        def effect(e):
                            return f"{e['kind']} [{e['address']:#x}:{e['size']}]={value(e['value'])}"

                        if effect(a) != effect(b):
                            self.data.setdefault(
                                "difference",
                                {"index": index, "left": a, "right": b},
                            )
                            self.line(f"event {index}  {effect(a)} vs {effect(b)}", 2)
                            break
                    else:
                        self.line(
                            f"{len(left['events'])} vs {len(right['events'])} events", 2
                        )
                        if len(left["events"]) != len(right["events"]):
                            self.data.setdefault(
                                "difference",
                                {
                                    "left_events": len(left["events"]),
                                    "right_events": len(right["events"]),
                                },
                            )
            for d in self.sample(item.get("differing_bytes", []), 3, "differing bytes"):
                self.data.setdefault("difference", dict(d, name=short(d["name"], 48)))
                self.line(
                    f"{d['name']}+{d['offset']}  [{d['left_address']:#x}]={d['left']:#04x} "
                    f"vs [{d['right_address']:#x}]={d['right']:#04x}",
                    2,
                )
        for row in self.sample(obs["final_memory"], 3, "ranges"):
            self.line(
                f"{row['name']}  {row['size']} bytes at "
                f"{row['left']:#x} vs {row['right']:#x}",
                2,
            )
        outside = r["writes_outside_final_memory"]
        if any(side["distinct_sites"] for side in outside.values()):
            self.line(
                "Write sites outside compared RAM  "
                + ", ".join(f"{k} {v['distinct_sites']}" for k, v in outside.items())
            )

    def targets(self):
        r = self.result
        rows = r["targets"]
        self.data["counts"] = {"targets": len(rows)}
        self.line(
            f"{r['status']}  {r['site']['offset']:#x} -> {len(rows)} targets, "
            f"exhausted={r['domain_exhausted']}"
        )
        self.issues(r)
        self.data["site"] = r["site"]["offset"]
        self.data["omitted_targets"] = max(0, len(rows) - 6)
        for row in self.sample(rows, 6, "targets"):
            dest = f"{row['address']['offset']:#x}"
            if "segment" in row:
                dest += f" ({row['segment']:04x}:{row['offset']:04x})"
            self.data.setdefault("targets", []).append(row["address"]["offset"])
            self.line(f"{dest} {row['destination']}, {replay(row['replay'])}", 2)

    def inspect(self):
        r = self.result
        if "instructions" in r:
            self.line(
                f"{r['status']}  {r['architecture']} at {r['address']:#x}, "
                f"{r['decoded_bytes']}/{r['selected_size']} bytes decoded"
            )
            for row in self.sample(r["instructions"], 6, "instructions"):
                self.line(f"{row['address']:08x}  {row['bytes']}  {row['instruction']}")
        else:
            self.line(
                f"{r['status']}  {r['architecture']} {r['format']}, entry {r['entry']:#x}"
            )
            for row in self.sample(r["functions"], 6, "listed symbols"):
                self.line(f"{row['address']:08x}  {row['name']} ({row['size']} bytes)")

    def render(self):
        r = self.result
        op = r.get("operation")
        if "reason" in r:
            self.data["reason"] = short(r["reason"])
        if op == "trace-query":
            self.data["counts"] = {"matches": len(r["matches"])}
            self.trace(r)
        elif op == "trace-queries":
            self.batch()
        elif op in ("analysis", "compare", "inspect", "query", "targets"):
            getattr(self, op)()
        elif op == "replay":
            self.line(f"{r['status']}  {replay(r)}  stop {r.get('stop')}")
        elif op == "graph":
            self.line(
                f"{r['status']}  {len(r['nodes'])} nodes, {len(r['edges'])} edges"
            )
        elif op in ("example", "schema") and self.full:
            self.lines.extend(
                json.dumps(
                    {k: v for k, v in r.items() if not k.startswith("_")}, indent=2
                ).splitlines()
            )
        elif op == "example":
            if "files" in r:
                self.line("Use --json for the file bundle  " + ", ".join(r["files"]))
            if "binary_hex" in r:
                if r.get("contract", {}).get("schema") == 1:
                    self.line(
                        "Machine contract for query or compare. Use --kind analysis for analyze."
                    )
                elif r.get("contract", {}).get("schema") == 2:
                    self.line(
                        "Analysis contract. Save --contract-only as example.json and the bytes as example.bin."
                    )
                self.line("Binary hex  " + r["binary_hex"])
            for cmd in r["commands"]:
                self.line(cmd.removesuffix(" --json"))
        elif op == "schema":
            schema = r.get("contract_schema", r.get("comparison_schema"))
            self.line(
                schema.get("title", "Contract")
                + "  (use --schema-only for JSON Schema)"
            )
            self.line("Required  " + ", ".join(schema.get("required", [])))
            self.line("Fields  " + ", ".join(schema["properties"]))
            if "next" in r:
                self.line(r["next"])
            if "claims" in schema["properties"]:
                self.line(
                    "For analyze use binquery schema --kind analysis --schema-only"
                )
        else:
            self.line(r["status"])
        if "reason" in r:
            self.line(r["reason"])
        if not self.full:
            self.bound()
        return self.data

    def bound(self):
        """Limit the entire wire result, including escaped UTF-8 and the newline."""

        def size():
            return (
                len(
                    json.dumps(
                        self.data, ensure_ascii=False, separators=(",", ":")
                    ).encode()
                )
                + 1
            )

        total = len(self.lines)
        keep = min(total, 7 if total > 8 else 8)
        while True:
            if keep < total:
                self.data["omitted_lines"] = total - keep
                del self.lines[keep:]
                self.lines.append(f"... {total - keep} lines omitted (--full)")
            if size() <= 2048 or keep <= 1:
                break
            keep -= 1
            if keep == 7 and total == 8:
                keep = 6
        if size() > 2048:
            # Extraordinary caller-defined strings or symbolic values. Leave the
            # verdict and the route to the original evidence instead of a partial row.
            self.data = {
                "operation": "summary",
                "result_operation": self.result.get("operation"),
                "status": short(self.data["status"], 48),
                "truncated": True,
                **{
                    k: self.data[k]
                    for k in (
                        "receipt_sha256",
                        "answer_index",
                        "answer_count",
                        "page",
                        "next_page",
                        "omitted_matches",
                    )
                    if k in self.data
                },
                "lines": [
                    self.lines[0],
                    "Large fields omitted. Use --json for the full result.",
                ],
            }


def event_fields(e):
    result = {
        k: e[k]
        for k in ("path", "id", "kind", "instruction", "size", "target", "overlap")
        if k in e
    }
    for k in ("address", "value"):
        if k in e:
            result[k] = e[k] if isinstance(e[k], int) else value(e[k])
    if isinstance(e.get("bytes"), list):
        result["bytes"] = [
            {
                "offset": b["offset"],
                "writers": [w["writer"] for w in b["writers"][:3]],
                "writer_count": len(b["writers"]),
            }
            for b in e["bytes"][:4]
        ]
        result["byte_count"] = len(e["bytes"])
    return result


def summarize(result, *, full=False, page=1):
    return Report(result, full, page).render()
