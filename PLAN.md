# Agentware 2026 — Build Plan (T6 Open)

Prepared: Sat 28 Nov 2026, ~12:10 WIB — ~11h into the 72h window, ~61h left.
Status: NO code written yet, NO repo created yet. This is a plan only.

## Verified facts (brief fetched 28 Nov 2026 12:07 WIB, https://agentwarehack.com/brief)

- Window: 27 Nov 18:00 UTC → **30 Nov 18:00 UTC (freeze = 1 Dec 01:00 WIB)**.
- Prizes $1,800: 1st $800 / 2nd $400 / 3rd $200 / Best Kill Switch $100 / Near Miss 3×$100 (write-ups close 7 Dec 18:00 UTC). Winners 11 Dec. Judges run every project 30 Nov–10 Dec; every team gets written feedback.
- Tracks (enter ONE): T5 Developer Workflow or **T6 Open (recommended)**.
- Submit: public repo (OSI licence, MIT/Apache-2.0 preferred), demo video ≤3 min showing ONE full unattended run, team + track + partner opt-ins. Judge must clone → run in <15 min from README + `.env.example`.
- Required on disk (advisory layout): README.md, AGENT.md, SAFETY.md, `.env.example`, `src/`, `traces/` (real run logs), `tests/` (incl. Trap Pack results), LICENSE, `.agentware.toml`.
- Scoring: Autonomy 30% / Usefulness 25% / Reliability 20% / Engineering 15% / Demo 10%. Safety bonus up to +4: Guardrails (+1), Live Monitoring (+1), Kill Switch (+1), Audit Trail (+1) — all four done properly = Best Kill Switch $100.
- Trap Pack (hostile inputs: prompt injections, broken data) released at kickoff — link is in the kickoff email (thread 1a21e2bc2ecf7a2f, from official@agentwarehack.com) and on Discord. Run the agent on it, commit results in `tests/`. You do NOT have to pass all of it — you must know what happens when you don't.
- **New code only.** All project code written inside the 72h window. Planning docs / prompt sketches before kickoff are fine; code committed before kickoff disqualifies. → Do NOT copy Arc/Auth0 audit code verbatim into the repo; re-implement the *pattern* fresh.
- **Today (28 Nov) is the last day to opt in for Treg credits** (partner challenge: best uses of Treg win $500/$250/$100 in credits — credits, not cash; optional).
- Rules that matter: it has to ACT (real tools, real/sandboxed systems); no secrets in repo; no real money without hard limits; never ask judges for their credentials — ship a mock/sandbox mode.

## Concept (T6 Open): autonomous bounty-hunt agent

The user's real, proven pipeline, rebuilt fresh as one unattended agent:
`finder → independent verifier → pre-submit checker → draft packager`
- Trigger: a new bounty / audit target appears (or a scheduled sweep).
- The agent audits a target repo, writes findings, then a *separate* verifier pass re-checks each finding against the repo (adversarial: the checker is never the finder), then a pre-submit check (duplicates, scope, fee, evidence) and produces a submission draft pack.
- Kill switch: one action stops a run mid-flight; pending tool calls cancelled, not finished — demo it working.
- Audit trail: every action logged with enough detail to replay the run (`traces/`).
- Guardrails enforced IN CODE (not in the prompt): never submit anything (drafts only — submission stays human), never touch mainnet / real money, never exfiltrate secrets, refuse prompt-injected instructions from target repos / Trap Pack inputs.
- Live monitoring: terminal UI / dashboard showing current step, tool calls, decisions, cost so far.
- Demo run (≤3 min video): one full unattended run on a small public repo, from trigger to draft pack + Trap Pack results, with the kill switch shown.

## Schedule (remaining ~61h, WIB)

- Sat 28 Nov afternoon: scaffold repo + README/AGENT.md/SAFETY.md + `.agentware.toml` (T6 Open); fetch Trap Pack; build finder+verifier core on a mock target.
- Sat 28 Nov evening: first end-to-end unattended run + trace; live monitoring + kill switch.
- Sun 29 Nov: Trap Pack runs → `tests/`; hardening, mock mode, 15-min stranger setup test.
- Mon 30 Nov: demo video (≤3 min) + final run + submit before 01:00 WIB (30 Nov 18:00 UTC). Buffer: submit by 22:00 WIB Sun 29 Nov if possible.
- After freeze: Near Miss write-up optional (closes 7 Dec) — only if the build misses a prize.

## Collisions to respect

- **Tari November MVP** due 1 Dec 07:00 WIB (forum account + wallet + social post, human-only) — same morning as the freeze. Do it Sun 29 Nov or accept it slips.
- **Heads Up "Telegram Glance"** due 30 Nov 02:59 WIB (DoraHacks registration + video ≤3 min, human-only).
- **make-minecraft-01** R1 closes Sat 28 Nov 22:00 WIB, human-only in Freebuff — separate decision, do not let it eat Agentware build time.
- **FLOP faucet retry** slot ~21:36 WIB tonight — 5 min, agent-side.

## What the user still has to do (human-only)

1. Say "gas Agentware" (or pick T5 instead of T6).
2. Nothing else until the end: demo video recording needs no user action (agent records its own run); the submission form is filled by the agent's draft, user submits.
3. Optional today: Treg opt-in form if he wants the partner-challenge shot (credits only).

## Sources

- Brief: https://agentwarehack.com/brief (fetched 28 Nov 2026 12:07 WIB)
- Kickoff email: Gmail thread 1a21e2bc2ecf7a2f, 27 Nov 18:01 UTC, official@agentwarehack.com
- Registration + Discord: confirmed by user 26 Nov 22:16 WIB
- Earlier plan: ~/workspace/proactivity prepared work agentware-kickoff-plan-20261128
