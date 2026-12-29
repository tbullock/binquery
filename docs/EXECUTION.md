# Follow a value through a program

Suppose a routine stores a value in memory and another instruction reads it.
You want to know which store supplied the read, and whether every input takes
that path. binquery can explore the inputs once, save the execution, and answer
several questions about it.

Run these examples from the repository root after installing binquery.

## Make a small program

```sh
python examples/saved_analysis.py trace-demo
```

The script creates `routine.bin` and `analysis.json`. The binary contains:

```asm
cmp ax, 5
jae clear
add ax, 3
jmp store
clear:
xor ax, ax
store:
mov [0200h], ax
mov bx, [0200h]
```

In plain terms, inputs 0 through 4 produce 3 through 7; all other inputs
produce zero. The last two instructions store that result and read it into BX.
AX starts symbolic, covering all 65,536 values of a 16-bit register.

The contract loads code at physical address `0x11000`, with CS=`0x1000`.
DS=`0x4000`, so `[0200h]` refers to physical address `0x40200`. The stop is
`0x11013`, immediately after the final instruction. These addresses come from
our example's contract; for another program, use its actual load arrangement.

## One run or a saved checkpoint?

Run `binquery analyze trace-demo/routine.bin --contract trace-demo/analysis.json`
for a first look. With `--questions questions.json` the same command answers
a JSON array of questions in memory. No cleanup is needed. Add `--save` if
you want to ask new questions later or continue unfinished paths.

## Pause and resume

Start with a deliberately small instruction budget:

```sh
binquery analyze trace-demo/routine.bin --contract trace-demo/analysis.json --save trace-demo/run.bq --steps 2
```

This returns `INCONCLUSIVE` with pending paths and exits with code 2. The
analysis reached its depth limit, and `run.bq` retains the unfinished states.
Continue them with a larger limit:

```sh
binquery analyze --resume trace-demo/run.bq --steps 128
binquery report trace-demo/run.bq
```

The result is `COMPLETE`, with two terminal paths. The limit is cumulative:
128 means each path may reach depth 128, not 128 additional instructions.

## Ask about memory

Does every input write the result word?

```sh
binquery query --analysis trace-demo/run.bq --kind access --access write --range 0x40200:2 --expect always
```

The answer is `ESTABLISHED`. Now ask which write supplies the read at `0x1100f`:

```sh
binquery query --analysis trace-demo/run.bq --kind last-write --site 0x1100f
```

For each path, both bytes come from the store at `0x1100c`. If the routine had
overwritten just one byte, the answer would identify a different supplier for
that byte. This is useful when reconstructing packed fields, overlapping
storage, or structures updated in several places.

The question defaults to `--expect possible`. Use `always` for a property that
must hold throughout the selected input domain, or `never` to test its absence.

## Choose a report size

The default report shows the answer and a few examples. A single trace
query shows three matches at a time. Add `--page 2` for the next three,
`--full` for the expanded text or `--json --summary` for a short JSON
response. The JSON summary includes the question, scope, selected events
and any blocking path. A comparison lists the selected outputs under
`observables`. The summary has `operation=summary`. Use a full export when
you need to replay a witness.

Match the path and event number together. On two paths, `p0:m0` and
`p1:m0` can be writes at different instructions. Each store changes the
watched value at most once for `counts.changed`, even when both bytes
change. `counts.stores` includes same-value writes. These counts cover
all matching paths. Symbolic values can leave the change unknown.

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

## Follow a real-mode far pointer

Where does the middle instruction store AX? The address comes from four
bytes in memory. The first instruction reads them as a 16-bit offset and
a 16-bit segment, in that order.

```asm
les bx, [0200h]
mov es:[bx], ax
mov dx, es:[bx]
```

With DS set to `4000h`, the pointer starts at `0x40200`. The bytes
`20 00 00 20` give BX = `0020h` and ES = `2000h`. Multiply the segment
by 16 and add the offset to get the destination, `0x20020`.

Run this Python example to check the address and find out where the
two bytes in DX came from. It keeps the analysis in a temporary directory.

```python
import json
from pathlib import Path
from subprocess import check_output, run
import sys
from tempfile import TemporaryDirectory

bq = [sys.executable, "-m", "binquery"]
model = json.loads(check_output([
    *bq, "example", "--kind", "analysis", "--arch", "real16", "--contract-only"
]))
code = bytes.fromhex("c41e0002 268907 268b17")
model["code"][0]["size"] = len(code)
model["stops"][0]["address"] = 0x11000 + len(code)
model["entries"][0]["registers"]["ax"] = 0x3142
model["memory"] = [
    {"address": 0x40200, "hex": "20000020"},
    {"address": 0x20020, "hex": "0000"},
]

with TemporaryDirectory() as work:
    Path(work, "code.bin").write_bytes(code)
    Path(work, "model.json").write_text(json.dumps(model))
    run([*bq, "analyze", "code.bin", "--contract", "model.json",
         "--save", "run.bq"], cwd=work, check=True)
    query = [*bq, "query", "--analysis", "run.bq", "--kind", "last-write"]
    for site in ("0x11000", "0x11007"):
        run([*query, "--site", site], cwd=work, check=True)
```

At `0x11000`, LES reads the offset (`m0`) and segment (`m1`) from
initial memory. At `0x11007`, the final read (`m3`) gets both bytes
from the store at `0x11004` (`m2`). DX ends up holding `0x3142`.
If you change just one byte of the pointer with an earlier store,
the first query will identify that store for the affected byte.

## Save results for a script

Add `--json` when another program needs to read the answer:

```sh
binquery report trace-demo/run.bq --json > trace-demo/report.json
binquery query --analysis trace-demo/run.bq --kind access --access write --range 0x40200:2 --expect always --json > trace-demo/writes.json
binquery summarize trace-demo/writes.json
binquery graph trace-demo/run.bq --view memory --format dot > trace-demo/memory.dot
```

Graphviz can turn the DOT file into a picture with
`dot -Tsvg trace-demo/memory.dot -o trace-demo/memory.svg`. Graph views include
control flow, calls, and memory dependencies.

## Read a saved result

Suppose a colleague sends you `writes.json`. You can read the result on a
different computer without the binary or checkpoint. Choose a view with
one of these commands.

```sh
binquery summarize trace-demo/writes.json
binquery summarize trace-demo/writes.json --full
binquery summarize trace-demo/writes.json --json
```

If your script already has the JSON bytes, pass them on standard input.
The example below checks whether every input writes the result word. The
digest ties the answer to the exact bytes your script received.

```python
import hashlib
import json
from pathlib import Path
import subprocess
import sys

raw = Path("trace-demo/writes.json").read_bytes()
result = subprocess.run(
    [sys.executable, "-m", "binquery", "summarize", "-", "--json"],
    input=raw, capture_output=True, check=True,
)
answer = json.loads(result.stdout)
assert answer["receipt_sha256"] == hashlib.sha256(raw).hexdigest()
question = answer["question"]
if (
    question["kind"] == "access"
    and question["access"] == "write"
    and question["range"] == [0x40200, 2]
    and question["expect"] == "always"
    and answer["status"] == "ESTABLISHED"
):
    print("Every input writes the result word.")
else:
    print(answer["status"], question)
```

`check=True` checks that binquery read the file. A successful read can
still report `INCONCLUSIVE` or `REFUTED`. Look at `status` to see what the
original run found.

To ask a **new** question, use the full analysis in `report.json` or
`run.bq`. For example, which store supplied the later read?

```sh
binquery query --analysis trace-demo/report.json --kind last-write --site 0x1100f
```

A saved query contains the answer to that query. A saved analysis contains
the paths needed for other trace questions. Only a compatible checkpoint
can resume unfinished execution.

## Read one answer from a batch

Ask about the writes and reads together, then look at just the writes.

```sh
cat > trace-demo/questions.json <<'JSON'
[
  {"kind":"access","access":"write","range":"0x40200:2"},
  {"kind":"access","access":"read","range":"0x40200:2"}
]
JSON
binquery query --analysis trace-demo/run.bq --questions trace-demo/questions.json --json > trace-demo/batch.json
binquery summarize trace-demo/batch.json --answer 0 --page 1 --json
```

Select a question by its position in the original array. The first is
`--answer 0`. Pages start at 1 and show up to three matches each.
If a summary includes `next_page`, repeat the command with that page number.

`batch_status` and `batch_counts` describe the entire batch. The
`answer_index`, `answer_status`, `counts` and events describe one question.
Counts include all its matches across paths and pages. By default, `status`
gives the batch verdict. With `--answer` it gives that answer's verdict.
The `receipt_sha256` stays the same for every answer and page from a file.

In a Unix shell you can pipe a compressed batch straight to binquery.

```sh
gzip -c trace-demo/batch.json > trace-demo/batch.json.gz
gzip -dc trace-demo/batch.json.gz | binquery summarize - --answer 0 --json
```

## Other questions

| Kind | What it answers |
| --- | --- |
| `access` | Does a read or write touch a byte range? |
| `last-write` | Which earlier write supplies each byte of a read? |
| `modified-code` | Were executed instruction bytes changed before execution? |
| `flow` | Can execution reach a selected destination? |
| `memory-effect` | At a boundary, does a range contain a repeated byte or a copy of the initial source bytes? |

For a fill or copy, select a destination with `--range`, the boundary with
`--to`, and `--effect fill --value BYTE` or `--effect copy --source ADDRESS`.
Copy compares disjoint ranges at a stop: the destination must have been written,
and the source must have been read without being overwritten. Use `--path` to
select a path. For access and last-write questions, `--event` selects a particular
visit when an instruction executes more than once.

## Describe your own execution

```sh
binquery schema --kind analysis --schema-only > analysis.schema.json
binquery example --kind analysis --arch real16 --contract-only > example.json
```

Analysis contracts use schema 2. They describe code and memory mappings, named
entries, initial registers, and optional stops. Each entry has a `program`,
`space`, and `load_context` so identical addresses in different programs or
overlays remain distinguishable. Mapping `permissions` describe readable,
writable, and executable storage. Code can be writable: binquery decodes the
bytes present when the instruction executes.

The execution model includes near and far transfers, explicit interrupt
handlers, stack frames, and declared port responses in 16-bit real mode. It
does not supply an operating system or infer device behavior. Add the code and
responses needed by the question. An unsupported instruction or missing input
appears in the report's issues.

## Keep the evidence you need

A report includes input hashes, mappings, entry identities, limits, path
conditions in SMT-LIB, ordered events, concrete witnesses, and native replay
results. Save the contract, report, question, and answer together when retaining
a finding. `report trace-demo/run.bq --check-inputs` verifies the original
files. Use `--check-resume` to also check the checkpoint and engine versions.
The diagnostic names any version that changed. The reported engine-state
size measures serialized data before compression. The archive on disk
also contains a report and uses compression.

The `.bq` file also contains Python machine states for continuation. Resume only
checkpoints you created and trust. Resume requires the same input files and
implementation; portable report, query, and graph operations do not restore
those states. There is currently no command to bundle and relocate the inputs.
