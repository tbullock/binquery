# Calling binquery

## Start with a short answer

Use `binquery --version` first. Plain text and `--json --summary`
fit within eight lines of text and 2 KiB per result. Use plain text at a
terminal and the JSON summary for a program. In a wrapper that appends
`--json`, pass `--summary` for exploratory calls. Graph exports keep their
original DOT or JSON format.

```sh
binquery analyze routine.bin --contract analysis.json
binquery analyze routine.bin --contract analysis.json --questions questions.json
binquery query --analysis saved.bq --kind access --access write --range 0x40201:1 --json --summary
binquery summarize result.json
```

The first two commands create no checkpoint. Add `--save run.bq` for later
questions or to resume unfinished paths. Keep temporary work in a private
directory and clean it up when the answer is recorded. Keep an agreed
evidence file when the caller needs to reproduce or verify the result.

Read the status before deciding what to do next.

* A trace summary gives `status`, `question`, `complete_for_question`,
  `events`, and a `witness` or `blocker` when available. Match `path` and
  `id` together. A replay belongs to the path that supplied its witness.
  Each store that changed any known watched bit counts once in
  `counts.changed`, across all matching paths. A symbolic value can leave
  `unknown_change` positive. A store of the same value can still supply a read.
* A machine query against a binary uses schema 1 claims. In its full
  export read `claims[].status`. It can lack a top-level status. A summary
  gives the overall status and the first claim needing attention.
* A batch gives the least settled or refuted question first and keeps its
  original zero-based `answer_index`. The full export retains every answer
  in file order. A comparison shows selected outputs in `observables` and
  the first difference when available.

## Reuse an earlier run

Keep the original `--json` bytes in a file and send its path with the short
answer. A reader can switch formats without the original executable.

```sh
binquery summarize result.json
binquery summarize result.json --full
binquery summarize result.json --json
binquery summarize - --json < result.json
```

The last command is a Unix shell example. A program can send the same
bytes to stdin. For a saved trace answer or batch, `receipt_sha256` covers
those bytes, including whitespace. Use `--page 2` on a single trace result
when the first page lists `next_page`. A successful read exits 0 even for
`INCONCLUSIVE` or `REFUTED`. Check the embedded `status`.

| What you have | What you can do |
| --- | --- |
| Full comparison or query JSON | Change the view with `summarize`. |
| Full analysis JSON | Use `report` or `query --analysis` for new trace questions. |
| Local `.bq` | Use `report`, `query --analysis` or resume with a compatible engine. |
| Short text or JSON with `operation=summary` | Locate the full export if you need omitted details. |

When a wrapper saves stdout separately, read that original file. A wrapper
may add its own status and timing fields to the answer it returns.

## Read a saved batch

```sh
binquery query --analysis saved.bq --questions questions.json --json > batch.json
binquery summarize batch.json --answer 0 --page 1 --json
```

Select a question by its position in the original array. The first is
`--answer 0`. Pages start at 1 and show up to three matches each.
If a summary includes `next_page`, repeat the command with that page number.

`batch_status` and `batch_counts` describe the entire batch. The
`answer_index`, `answer_status`, `counts` and events describe one question.
Counts include all its matches across paths and pages. By default, `status`
gives the batch verdict. With `--answer` it gives that answer's verdict.
The `receipt_sha256` stays the same for every answer and page from a file.

## Which store supplied the high byte?

This example writes the word `0x1234`, stores `0x12` over its high byte and
then reads the word. The second store leaves the value unchanged. Does it
still supply the high byte of the read?

Run this in a Unix shell with Python 3 and binquery on the search path.
Python removes the temporary directory when the block ends.

```sh
python3 - <<'PY'
import json
from pathlib import Path
from subprocess import check_output, run
from tempfile import TemporaryDirectory

with TemporaryDirectory() as work:
    def bq(*args):
        run(["binquery", *args], cwd=work, check=True)

    raw = bytes.fromhex("c70600023412 c606010212 a10002")
    model = json.loads(check_output([
        "binquery", "example", "--kind", "analysis", "--arch", "real16",
        "--contract-only"
    ]))
    model["code"][0]["size"] = len(raw)
    model["stops"][0]["address"] = model["code"][0]["address"] + len(raw)
    Path(work, "code.bin").write_bytes(raw)
    Path(work, "model.json").write_text(json.dumps(model))
    bq("analyze", "code.bin", "--contract", "model.json", "--save", "run.bq")
    query = ["query", "--analysis", "run.bq"]
    bq(*query, "--kind", "access", "--access", "write", "--range", "0x40201:1")
    bq(*query, "--kind", "access", "--access", "read", "--range", "0x40200:2")
    bq(*query, "--kind", "last-write", "--path", "p0", "--event", "m2")
PY
```

The first query finds two stores and one value change. The next finds the
read at `0x1100b` as `p0:m2`. The last query shows where each byte came from.

```text
byte +0 from m0 at 0x11000
byte +1 from m1 at 0x11006
```

You can also select this read by `--kind last-write --site 0x1100b`.
Use `--range` with `access`. Use a read site or a path and read event with
`last-write`. Event numbers start over on each path.

## Contracts and adapters

Reuse the caller's verified mappings, code extents, entries, and input ranges.
A disassembler adapter can generate the mechanical JSON fields; the caller
still owns facts about arguments, stack frames, external responses, and memory
mutability. Keep that translation in the consumer, rather than teaching
binquery about a particular project database.

For 16-bit code, preserve segment:offset identity as well as the physical
address. Record the architecture and entry's `program`, `space`, and
`load_context`. Analysis mappings carry `permissions`; writable code is allowed
and is decoded from the current machine state. Do not mark a mutable table
immutable simply because its initial bytes came from a file.

Version 0.10.0 supports real-mode `LES r16,m16:16` and unprefixed
`IMUL r16`. For LES, map all four pointer bytes and check that the
segment has one possible value per path. For IMUL, check DX:AX and
the instruction's `after_flags` in the full trace. CF and OF indicate
signed overflow. PF, AF, ZF and SF are undefined.

Unlisted general registers are symbolic. Reads still need declared memory or
memory written by the program. Real mode requires concrete CS, DS, ES, SS and
SP. Missing segment values or unknown external behavior need caller evidence,
not a guessed contract. Use the published schema and runtime validation;
neither infers those facts.

Match the supplied contract to the claim: entries, register and memory domains,
permissions, external responses, stopping boundaries and query filters. Keep the
approved contract with the result. A completion flag means this declared domain
finished; written scope text cannot expand it. If the consumer cannot check that
binding, report the missing check before promoting a worker proposal.

The first byte of a code range comes from `offset` in the supplied file,
defaulting to zero. A padded image often needs both `address` and `offset`.
When RETF lands outside the code mappings, declare the physical stop and
caller CS together, for example
`{"address":"0x22234","segment":"0x2100","kind":"return"}`.
A machine `return_equals` claim needs a normal return stop.

## Resume only when the stopping point matters

For example, a two-step run can leave p0 at 0x1100c before the selected
read. If the blocker says `instruction limit (raise --steps above 2)`,
continue that run with `binquery analyze --resume run.bq --steps 16`.
A missing memory mapping instead needs a corrected contract and a fresh run.
Choose a new path for `--save`. Limits on fresh runs can be below the defaults.
On resume the existing limits are the minimum.

Reading a completed result and resuming machine execution are different tasks.
`report --check-inputs` checks input files only. Use
`report run.bq --check-resume` to also check the checkpoint and engine versions.
`report`, `query --analysis` and `graph` accept either `.bq` or exported analysis
JSON without restoring machine states. They do not requalify historical results
under the current engine. Preserve provenance; a relevant correctness fix may
require an explicit fresh analysis. Older releases combined the two checks.
Resume requires a trusted local `.bq` with matching inputs and engine versions.
JSON cannot resume execution; never edit identities to force compatibility.

Save a JSON report, question JSON and answer JSON for durable findings. Retain
the contracts and input hashes with them. A local checkpoint is useful for
continuation; it is not a relocatable bundle of input files. Exported analysis
JSON retains the original input paths and hashes; moving the JSON alone does
not move those inputs or establish trust in the claimed result.

## Shell and wrapper calls

Pass individual arguments to a wrapper. For a wrapper that adds `--json`,
this exploratory request returns a compact view.

```json
{"arguments":["analyze","routine.bin","--contract","analysis.json","--summary"]}
```

Use the wrapper's own output capture. Its successful process or transport
status can contain binquery `INCONCLUSIVE` and exit code 2. Read `status` and
the native result code: use `binquery_exit_code` when supplied, or the wrapper's
documented nested code. An outer `exit_code` may describe only transport. The
`output` field may be an artifact path, not the analysis. Save paths remain inside
the caller's writable workspace. Do not broaden permissions to resume a run.

Comparisons exit 0 for agreement, 1 for a difference, 2 for incomplete work,
3 for invalid input, and 4 for a tool error. Saved trace queries use
`ESTABLISHED`, `REFUTED`, and `INCONCLUSIVE`. For `targets`, inspect `complete`,
`domain_exhausted`, `issues`, the initial assumptions, each target's witness and replay; use
`--require-complete` when the shell needs incompleteness to fail the command.

## Choosing a trace question

`access` selects reads or writes. `last-write` identifies the suppliers of each
byte at a read; partial writes can produce several suppliers. `modified-code`
finds executed instructions whose bytes were changed. `flow` asks whether an
execution reaches a destination. `memory-effect` checks a byte fill or snapshot
copy at an explicit `--to` stop. Copy requires disjoint ranges, a written
destination, and a source read without intervening writes. For access and
last-write questions, use `--path` and `--event` to distinguish repeated visits.
Use `--questions FILE` for a JSON array of related questions.

`possible` asks for a satisfying case; `always` asks whether the property holds
throughout the selected domain; `never` asks whether it is absent. A partial
trace can establish a witnessed possibility but cannot justify a universal
absence claim. Read each answer's scope and status. Path/event selection and
`--within-steps` limit the claim. Preserve unknown flag origins: saving/restoring
an undefined bit can succeed while using it in a decision remains unsupported.

## Read a comparison

A result such as `DIFFERENT` with `dx 0x1234 vs 0x5678` identifies one
concrete disagreement. Read `example_input`, `difference` and the two
`replay` fields together. To test relocation, use
`binquery example --kind layout --arch real16 --json > layout.json`.
Write each entry of `files` to the matching filename, decoding `hex` as
bytes and serializing `json` as JSON. Run the two listed commands without
their final `--json`. Corresponding RAM and near pointer offsets agree.
Adding `--effects` also compares raw access addresses, which differ after
relocation.
