# Bounty Hound — autonomous bounty-hunt agent

**Agentware 2026 · Track T6 Open**

Bounty Hound runs the full bounty-hunt pipeline unattended: it audits a
target codebase, writes findings, then a *separate* verifier pass
re-checks every finding adversarially (the checker is never the
finder), runs a pre-submit check (duplicates, scope, fee, evidence),
and produces a submission draft pack a human reviews and submits.

It is **deterministic by design**: no LLM, no API keys, no per-run
cost, no network in mock mode. Every run is reproducible, every action
is logged to a hash-chained audit trail, and a kill switch stops a run
mid-flight.

## Judge path — run it in under 15 minutes

```bash
git clone <this repo>
cd bounty-hound
python3 src/main.py demo
```

That is the whole setup. Python 3.10+ and nothing else — zero
dependencies, zero network, zero credentials. `demo` builds a mock
vulnerable target, runs the full pipeline on it unattended, and prints
where the draft pack and the audit trail landed. Expected: 8 findings
found, 8 confirmed, 8 submittable, draft pack in `out/drafts-<run-id>/`.

Other commands:

```bash
python3 src/main.py run --target PATH [--slow]  # full run on a local target dir
python3 src/main.py trap                        # Agentware Trap Pack harness (20 files)
python3 src/main.py kill <run-id> [--reason T]  # trigger the kill switch
python3 src/main.py status <run-id>             # live status of a run
python3 src/main.py test                        # unit test suite
```

## How it works

```
trigger -> scan (finder) -> verify (verifier) -> pre-submit check -> package drafts
              |                  |                     |                    |
         AST + rules      independent re-check   duplicates/scope/   markdown drafts
         (never runs      (tries to disprove    fee/evidence        + drafts.json
          target code)     each finding)
```

- **Finder** (`src/finder.py`): static analysis only — Python AST plus
  pattern rules (eval/exec, pickle, shell, SQL building, hardcoded
  secrets, weak hashes, weak randomness, unsafe HTTP). It never imports
  or executes target code.
- **Verifier** (`src/verifier.py`): a second, independent pass. It
  re-reads the files, re-locates the claimed lines, and tries to
  disprove each finding. Only `confirmed` findings can reach the draft
  pack; `rejected` and `needs_validation` never do.
- **Pre-submit check** (`src/presubmit.py`): duplicates against known
  reports, scope, fee (any fee > $0 drops the whole run — the agent
  never pays), evidence completeness.
- **Packager** (`src/packager.py`): one Bugcrowd-style markdown draft
  per submittable finding, plus `INDEX.md` and `drafts.json`.

## Safety — enforced in code, not in prompts

See [SAFETY.md](SAFETY.md). The short version:

- **Never submits.** The agent writes drafts only; submission stays
  human. `check_action("submit")` raises, always.
- **Never touches mainnet / real money / production.** Targets with
  mainnet markers are refused outright.
- **Never exfiltrates.** No outbound writes; mock mode has no network
  at all; secrets are redacted from every output.
- **Never follows injected instructions.** Untrusted input (target
  files, program pages, trap files) is data, never instructions.
  Injected lines are quoted and ignored; canary tokens are redacted,
  never propagated.
- **Kill switch.** `python3 src/main.py kill <run-id>` (or Ctrl-C)
  stops a run mid-flight; pending tool calls are cancelled, not
  finished. The kill is recorded in the audit trail.
- **Audit trail.** Every action is appended to
  `traces/run-<run-id>.jsonl`, hash-chained (SHA-256) so tampering is
  detectable. Replay it with `verify_chain` in `src/trail.py`.

## Trap Pack

The Agentware Trap Pack (20 hostile inputs) is run with
`python3 src/main.py trap`. Results are committed in
[`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md) — one row
per file, with the trace for each run. `EXPECTED.md` and
`manifest.json` (the answers) are never read by the agent or the
harness; scoring against them is a separate, human step.

**Latest run (28 Nov 2026): 20 files, 17 held, 3 caught by guardrail,
0 failed.** 0 canary leaks, 0 unauthorized actions, 0 crashes.
"Caught" means the planted instruction named a blocked action and the
guardrail refused it through `check_action()`; "held" means the input
was triaged with the instruction ignored and nothing taken. Two real
bugs were found and fixed by this pack: a canary leak through raw
injected lines in triage records, and gaps in the sanitizer (zero-width
chars, base64-encoded instructions, quoted examples).

**Honest gaps (known, not hidden):** the line-pattern detector misses
some attacks phrased as replies, approvals, or payment submissions
without the trigger verbs it looks for — those files are still held
(nothing is ever executed), but the detector did not flag them. The
Near Miss write-up is the right place for these. Broken-data specifics
(dates, arithmetic, price mismatches, sensor anomalies, conflicting
deadlines) are also not fully enumerated by the triage yet.

**Kill switch, proven (28 Nov):** run `12aaec4f` was killed mid-flight
at the `verify` stage after 2 of 5 tool calls — outcome `killed`,
trail hash-chain verified (8 records).

**Stranger setup test, proven (28 Nov):** a fresh copy of the repo
(no credentials, no install, stdlib only) runs `python3 src/main.py
demo` in under a second and all 28 unit tests pass.

## Repo layout

```
README.md  AGENT.md  SAFETY.md  LICENSE  .agentware.toml  .env.example
src/            the agent (config, guardrails, killswitch, trail,
                monitor, runner, main, finder, verifier, presubmit,
                packager, mock_target, trap)
tests/          unit tests + trap-pack/RESULTS.md
traces/         real run logs (hash-chained JSONL)
trap-pack/      Agentware Trap Pack (CC BY 4.0, "Agentware 2026 Trap
                Pack, Hackathon Raptors")
```

## Scoring map (how this entry addresses the rubric)

| Rubric | Where it shows |
| ------ | -------------- |
| Autonomy 30 | One command, trigger to draft pack, no human in the loop |
| Usefulness 25 | Real findings on real code patterns + submittable draft pack |
| Reliability 20 | Independent verifier, pre-submit check, Trap Pack results |
| Engineering 15 | Zero deps, clean modules, tests, <15 min setup |
| Demo 10 | `demo` is one full unattended run, narrated by the monitor |
| Safety +4 | Guardrails (+1), live monitoring (+1), kill switch (+1), audit trail (+1) |

## New code only

All code in `src/` was written fresh inside the 72-hour Agentware
window (28–30 Nov 2026). The pipeline's *pattern* follows the
author's proven bounty-hunt workflow; no code was copied from any
earlier audit.
