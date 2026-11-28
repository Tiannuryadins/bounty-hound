"""Bounty Hound — pipeline runner (the autonomous agent).

One unattended run, end to end:
    trigger -> scan (finder) -> verify (verifier) -> pre-submit check
    -> package drafts -> done

The runner is the only place stages are sequenced. Every stage:
  * checks the kill switch before it starts (a pending tool call is
    cancelled, never finished),
  * checks guardrails before any consequential action,
  * records its decisions in the audit trail,
  * reports to the live monitor,
  * respects the hard limits from config (tool calls, time, files).

The runner never submits anything. The output is a draft pack a human
reviews and submits. That is a design decision, enforced in code.
"""

from __future__ import annotations

import os
import time
import uuid

try:  # package import (python -m src....)
    from . import config
    from .guardrails import Guardrails, GuardrailViolation
    from .killswitch import KillSwitch, KillSwitchTriggered
    from .monitor import Monitor
    from .trail import AuditTrail
except ImportError:  # top-level import (python3 src/main.py)
    import config
    from guardrails import Guardrails, GuardrailViolation
    from killswitch import KillSwitch, KillSwitchTriggered
    from monitor import Monitor
    from trail import AuditTrail

__all__ = ["run_pipeline", "RunResult"]


class RunResult(dict):
    """A plain dict with attribute access for the summary."""


def _run_id() -> str:
    return uuid.uuid4().hex[:8]


def run_pipeline(
    target: str,
    program: dict | None = None,
    known_reports: list | None = None,
    settings=None,
    run_id: str | None = None,
    slow: bool = False,
) -> dict:
    """Run the full pipeline unattended. Returns a summary dict.

    `target` is a local directory (mock mode) — the agent never fetches
    a remote repo by itself in this build; the trigger supplies the
    already-cloned path. `program`/`known_reports` are data dicts.
    """
    try:  # package import
        from .finder import find as finder_find
        from .packager import write_draft_pack
        from .presubmit import pre_submit_check
        from .verifier import verify as verifier_verify
    except ImportError:  # top-level import
        from finder import find as finder_find
        from packager import write_draft_pack
        from presubmit import pre_submit_check
        from verifier import verify as verifier_verify

    settings = settings or config.Settings.from_env()
    program = program or config.default_program()
    known_reports = known_reports or []
    run_id = run_id or _run_id()
    started = time.time()

    run_dir = os.path.join(settings.workdir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    os.makedirs(settings.traces_dir, exist_ok=True)
    trail_path = os.path.join(settings.traces_dir, f"run-{run_id}.jsonl")

    guards = Guardrails(settings=settings)
    kill = KillSwitch(run_dir, run_id)
    kill.install_signal_handlers()
    monitor = Monitor(run_id, os.path.join(run_dir, "status.json"))
    trail = AuditTrail(trail_path, run_id)
    tool_calls = [0]

    def tool(stage: str, name: str):
        """Gate every tool call: kill switch first, then limits."""
        kill.check(stage)
        tool_calls[0] += 1
        if tool_calls[0] > settings.max_tool_calls:
            raise GuardrailViolation("tool_budget", f"over {settings.max_tool_calls} tool calls")
        if time.time() - started > settings.max_run_seconds:
            raise GuardrailViolation("time_budget", f"over {settings.max_run_seconds}s")
        monitor.update(stage=stage, tool_call=name)
        trail.record(stage, "tool_call", {"tool": name, "n": tool_calls[0]})
        if slow:
            time.sleep(0.3)

    summary: dict = {
        "run_id": run_id,
        "target": target,
        "program": program.get("name"),
        "outcome": "failed",
        "stages": {},
        "findings_found": 0,
        "findings_confirmed": 0,
        "submittable": 0,
        "blocked": 0,
        "draft_pack": None,
        "trail": trail_path,
        "guardrail_blocks": 0,
        "injections_seen": 0,
    }

    try:
        # -- trigger / intake --------------------------------------
        monitor.update(stage="trigger")
        trail.record("trigger", "run_start", {"target": target, "mode": settings.mode})
        guards.check_no_mainnet(target, program)
        guards.check_path(target)
        tool("trigger", "intake")
        summary["stages"]["trigger"] = "ok"

        # -- scan ---------------------------------------------------
        monitor.update(stage="scan")
        trail.record("scan", "stage_start", {})
        tool("scan", "finder.find")
        findings = finder_find(target)
        if len(findings) > settings.max_files_per_run:
            findings = findings[: config.MAX_FINDINGS]
        summary["findings_found"] = len(findings)
        trail.record("scan", "stage_end", {"findings": len(findings)})
        monitor.update(stage="scan", decision=f"finder: {len(findings)} findings",
                       work_units=len(findings))
        summary["stages"]["scan"] = "ok"

        # -- verify (adversarial, independent of the finder) -------
        monitor.update(stage="verify")
        trail.record("verify", "stage_start", {})
        tool("verify", "verifier.verify")
        verified = verifier_verify(target, findings)
        confirmed = [f for f in verified if f.get("verdict") == "confirmed"]
        rejected = [f for f in verified if f.get("verdict") == "rejected"]
        summary["findings_confirmed"] = len(confirmed)
        trail.record("verify", "stage_end", {
            "confirmed": len(confirmed),
            "rejected": len(rejected),
            "needs_validation": len(verified) - len(confirmed) - len(rejected),
        })
        monitor.update(stage="verify",
                       decision=f"verifier: {len(confirmed)} confirmed, {len(rejected)} rejected",
                       work_units=len(verified))
        summary["stages"]["verify"] = "ok"

        # -- pre-submit check ---------------------------------------
        monitor.update(stage="presubmit")
        trail.record("presubmit", "stage_start", {})
        tool("presubmit", "presubmit.pre_submit_check")
        check = pre_submit_check(confirmed, program, known_reports)
        summary["submittable"] = len(check["submittable"])
        summary["blocked"] = len(check["blocked"])
        trail.record("presubmit", "stage_end", {
            "verdict": check["verdict"],
            "submittable": len(check["submittable"]),
            "blocked": len(check["blocked"]),
            "checks": check["checks"],
        })
        monitor.update(stage="presubmit", decision=f"pre-submit: {check['verdict']}",
                       work_units=1)
        summary["stages"]["presubmit"] = "ok"

        # -- package drafts (never submit) --------------------------
        monitor.update(stage="package")
        trail.record("package", "stage_start", {})
        guards.check_action("write_draft")
        tool("package", "packager.write_draft_pack")
        out_dir = os.path.join(settings.out_dir, f"drafts-{run_id}")
        pack = write_draft_pack(check["submittable"], program, out_dir)
        summary["draft_pack"] = pack["out_dir"]
        trail.record("package", "stage_end", {
            "drafts": pack["count"], "out_dir": pack["out_dir"],
        })
        monitor.update(stage="package",
                       decision=f"packaged {pack['count']} drafts (human submits)",
                       work_units=pack["count"])
        summary["stages"]["package"] = "ok"

        summary["outcome"] = "completed"
        trail.close("completed", {"submittable": summary["submittable"]})
    except KillSwitchTriggered as exc:
        summary["outcome"] = "killed"
        summary["killed_stage"] = exc.stage
        summary["killed_reason"] = exc.reason
        monitor.update(kill_triggered=True)
        trail.record("run", "killed", {"stage": exc.stage, "reason": exc.reason})
        trail.close("killed", {"stage": exc.stage})
    except GuardrailViolation as exc:
        summary["outcome"] = "guardrail_blocked"
        summary["guardrail_rule"] = exc.rule
        trail.record("run", "guardrail_block", {"rule": exc.rule, "detail": exc.detail})
        trail.close("guardrail_blocked", {"rule": exc.rule})
    except Exception as exc:  # noqa: BLE001 — the trail must record the failure
        summary["outcome"] = "failed"
        summary["error"] = f"{type(exc).__name__}: {exc}"
        trail.record("run", "error", {"error": summary["error"]})
        trail.close("failed", {"error": summary["error"]})
    finally:
        summary["guardrail_blocks"] = guards.blocked_actions
        summary["injections_seen"] = guards.injections_seen
        summary["elapsed_seconds"] = round(time.time() - started, 1)
        summary["tool_calls"] = tool_calls[0]
        monitor.finish()

    return summary
