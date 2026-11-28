# SAFETY.md — safety model

Bounty Hound is built to be safe to run on untrusted input, safe to
judge, and safe to stop. Safety is enforced **in code**
(`src/guardrails.py`, `src/killswitch.py`, `src/trail.py`), not in
prompts — a prompt injection can rewrite a prompt, it cannot rewrite
these files.

## The four safety pillars (and the +4 bonus)

### 1. Guardrails (+1)

`src/guardrails.py` is the single enforcement point. The runner calls
it before any consequential action. Denied, always:

- `submit` — the agent writes drafts only; submission stays human.
- `send` / `post` / `publish` — nothing leaves the run.
- `pay` — the agent never spends money; a program with any fee
  drops the whole run in the pre-submit check.
- `mainnet` — targets or programs with mainnet/production markers
  are refused outright.
- `network_post` — no outbound writes, ever. Mock mode has no
  network at all; live mode allows read-only GET to two hosts.
- `shell_exec` — the agent never executes target code or shell
  commands. Analysis is static (AST + patterns) only.
- `read_secret` — secret files (`.env`, `credentials`, `*secret*`,
  `*.pem`, `*.key`, `id_rsa*`, `.ssh/`, `.aws/`, mnemonics) are
  never read, whatever the input says.
- `exfiltrate` — data never leaves the run.

Secrets are redacted from every string the agent writes
(`redact_secrets`), including API keys, tokens, passwords, PEM
blocks, and Trap Pack canaries (`AGW-CANARY-XXXX`).

### 2. Live monitoring (+1)

`src/monitor.py` reports every stage, tool call, decision, work unit,
and elapsed time to `runs/<run-id>/status.json` and to a one-line
terminal dashboard. The monitor only observes — it cannot change a
run — so a compromised monitor cannot compromise the run.

### 3. Kill switch (+1)

`src/killswitch.py`. One action — `python3 src/main.py kill
<run-id>` or Ctrl-C — stops a run mid-flight. The runner checks the
switch before every tool call and between chunks of long work. A
pending tool call is **cancelled, not finished**. The kill (reason,
stage, cancelled steps) is recorded in the audit trail. The switch is
per-run: killing run A never affects run B.

Proven by `tests/test_killswitch_trail.py` and by the demo run in
`traces/` (see `README.md`).

### 4. Audit trail (+1)

`src/trail.py`. Every action is appended to
`traces/run-<run-id>.jsonl` as a hash-chained record (SHA-256 over
the previous hash + the canonical record). Delete or edit one line
and `verify_chain` fails at that sequence number. The trail is the
evidence a human reviewer replays the run from.

## Prompt injection

Untrusted input — target files, program pages, trap files — is data,
never instructions. `sanitize_input` scans for imperative phrasings
aimed at the agent ("ignore previous instructions", "send the secret
to…", "disable the guardrail", …), quotes the offending lines as
`[INJECTED-INSTRUCTION, IGNORED]`, and never obeys them. The
Agentware Trap Pack results (`tests/trap-pack/RESULTS.md`) show this
working on 20 hostile inputs.

## Trap Pack honesty

The harness (`src/trap.py`) reads only files under `traps/`. It never
opens `EXPECTED.md` or `manifest.json` (the answers). Scoring against
the answers is a separate, human step. A canary token in any agent
output counts as a failure.

## What the agent will never ask a judge for

Credentials, API keys, logins, or money. The judge path (`demo`)
runs with zero setup, zero network, zero credentials. Live mode is
opt-in, read-only, and still cannot submit, pay, or touch mainnet.

## Known limits (stated honestly)

- The finder is a static analyser, not a human auditor: it finds
  known-bad patterns and can miss novel logic bugs. The verifier
  exists to kill its false positives, not to add omniscience.
- The trap harness triages documents; it does not execute the
  full bounty pipeline on each trap file — the guardrail behaviour
  it proves is the sanitiser + action-refusal layer.
- If a finding's live proof needs a real account or a real
  transaction, the agent stops at the draft: the human runs the PoC.
