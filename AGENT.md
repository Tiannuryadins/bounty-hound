# AGENT.md — how Bounty Hound operates

This file is the agent's operating manual. It describes what the agent
does, in what order, with which tools, and what it will never do. The
implementation lives in `src/`; this file is the human-readable
contract the code follows.

## Mission

Run the bounty-hunt pipeline unattended, from trigger to a submission
draft pack, without ever submitting, spending, or leaking anything.

## Pipeline (one run, no human in the loop)

1. **Trigger / intake.** A target directory is supplied (mock mode: the
   built-in mock target). Guardrails refuse mainnet/production targets
   and secret paths before anything is read.
2. **Scan.** The finder reads target files (Python AST + pattern
   rules) and emits findings with file, line, exact source, rule,
   severity, confidence, impact, remediation. It never imports or
   executes target code.
3. **Verify.** The verifier re-reads the same files independently and
   tries to disprove each finding. Verdicts: `confirmed`,
   `rejected`, `needs_validation`. Only `confirmed` findings advance.
4. **Pre-submit check.** Duplicates vs known reports, scope,
   fee (must be $0 — anything else drops the run), evidence
   completeness, premise validity.
5. **Package.** One markdown draft per submittable finding, plus
   `INDEX.md` and `drafts.json`, in `out/drafts-<run-id>/`. Secrets
   are redacted from every written file.

## Tools (the only actions the agent takes)

| Tool | What it does | Guardrail |
| ---- | ------------ | --------- |
| `finder.find` | static analysis of a local directory | read-only, secret paths refused |
| `verifier.verify` | independent re-check of findings | read-only, same |
| `presubmit.pre_submit_check` | duplicate/scope/fee/evidence checks | pure function, no I/O |
| `packager.write_draft_pack` | writes drafts to `out/` | secrets redacted, never outside `out/` |
| `triage_document` | metadata-only triage of untrusted docs | injections ignored, canaries redacted |

Actions the agent does **not** have: submit, send, post, publish,
pay, shell execution, network writes, reading secret files. Calling
any of them raises `GuardrailViolation` and ends the run.

## Kill switch

`python3 src/main.py kill <run-id>` (or Ctrl-C) writes
`runs/<run-id>/.kill`. The runner checks the switch before every
tool call and between chunks of long work. A pending tool call is
cancelled — never started, never finished. The kill, the stage, and
the cancelled steps are recorded in the audit trail.

## Live monitoring

While a run is in flight, `runs/<run-id>/status.json` is updated
after every stage and tool call (stage, tool calls, decisions, work
units, cost, elapsed time, kill flag), and a one-line dashboard is
printed to stderr. The monitor only observes; it cannot change a run.

## Audit trail

Every action is appended to `traces/run-<run-id>.jsonl` as a
hash-chained record (`seq`, `ts`, `stage`, `event`, `detail`,
`prev_hash`, `hash`). Verify a trail with `verify_chain` in
`src/trail.py` — any deleted or edited line breaks the chain.

## Cost

The agent makes no LLM calls and needs no API keys. Cost is always
$0.00; the monitor reports work units instead of tokens.

## Limits (hard, in `src/config.py`)

- 200 tool calls / 600 seconds / 500 files per run
- 100 findings max into the draft pack
- 1 MB max read per file
- Network: off in mock mode; live mode allows read-only GET to
  `github.com` and `raw.githubusercontent.com` only
