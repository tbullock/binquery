---
name: binquery
description: Use binquery to compare compiled routines, explore bounded execution, trace memory writes, or enumerate indirect targets. Record and investigate binquery bugs or usability friction from actual calls. Use for a concrete machine-code question or binquery maintenance request.
---

# binquery

Choose the smallest question that resolves the caller's uncertainty. A routine
that already has adequate evidence does not need another symbolic analysis.

## Start small

Look for a saved result before running the solver. With binquery 0.9.0,
choose the command that fits the file.

* Read a full export with `binquery summarize result.json`. For a script,
  use `binquery summarize - --json` and send the original bytes to stdin.
  Add `--full` to the text command to see more detail.
* Select the first saved batch answer with `--answer 0`. Read its `status`
  even when formatting exits 0.
* Ask new trace questions with `query --analysis` on a full analysis JSON
  or a checkpoint. Use `analyze --resume` only for an unfinished checkpoint.

For a new run, start with short text or `--json --summary`. Save full
`--json` when another reader may want to change views. Keep `--save` for
checkpoints. The [calling guide](references/calling.md#reuse-an-earlier-run)
shows file and pipe examples and a runnable last-writer experiment.

## Choose a command

| Question | Command and contract |
| --- | --- |
| Do two implementations preserve selected outputs? | `compare`, machine schema 1; add a comparison contract for named memory or relocated storage. |
| Is a register preserved, a return constant, or a read unreachable? | `query`, machine schema 1 claims. |
| Which destinations can this indirect transfer reach? | `targets --site` enumerates feasible destinations with schema 1. Use `query --analysis` with `--kind flow --site` for edges in a saved trace. |
| What executes, what changes, and which write supplies a read? | `analyze`, analysis schema 2; then `query --analysis`, `report`, or `graph`. |

Start with the installed `binquery --version` and the relevant command's
`--help`. Reuse a supplied contract or saved analysis. `schema --kind analysis
--schema-only` and `example --kind analysis --arch real16 --contract-only` describe the
current execution interface. Examples are synthetic starting points, not
evidence for another binary's initial state.

Read [calling.md](references/calling.md) when preparing a contract, resuming
execution, or using a wrapper. The public
[tutorials](https://github.com/tbullock/binquery#learn-by-doing) include complete
examples for bit extraction, compiled C/C++, and saved execution.

## Interpret the result

Use the question's result and scope, not just process success. Record the input
identities, declared domain, selected outputs, and replay result with the answer.
Check the actual contract and query filters against the claim. A result for
inputs 0–7 does not establish a claim about every 16-bit input, even when it
finds the expected targets. Use the caller's acceptance checks for that binding.
An observed target is not automatically a valid function entry. A representative
replay checks a concrete case; symbolic coverage comes from the retained domain
and completion fields.

If execution stops at a cap, inspect the retained reason and raise only the
relevant limit. If the contract lacks a caller fact, obtain that fact or leave
the question unresolved. Do not substitute zeroes for unknown input or invent
an external service's behavior to obtain a successful result.

## Report a problem

For a usability review, [grade the first reply](references/reporting.md#assess-the-first-reply)
against the question the caller asked. Include one example and any follow-up
the caller needed. Keep the grade separate from the analysis verdict.

Report reproducible bugs, repeated manual work, confusing results, and missing
capabilities that obstruct the current task. Keep working when a justified
workaround exists, and record it. Do not retry an unchanged failure repeatedly.

Use [reporting.md](references/reporting.md) to save a small local report with
`scripts/report_issue.py`. Include its path in the caller's existing handoff.
The helper does not contact anyone, create GitHub issues, or schedule work.
Read the same reference when asked to maintain binquery: inspect open reports,
reproduce the problem, fix it at the appropriate layer, and retain the result.
