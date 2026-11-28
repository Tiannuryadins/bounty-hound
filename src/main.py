"""Bounty Hound — command-line interface.

    python3 src/main.py demo     # full unattended run on the built-in mock target
    python3 src/main.py run --target PATH [--slow]
    python3 src/main.py trap     # run the Agentware Trap Pack harness
    python3 src/main.py kill RUN_ID [--reason TEXT]
    python3 src/main.py status RUN_ID
    python3 src/main.py test     # unit test suite

`demo` is the judge path: zero setup, zero network, zero credentials.
It builds a mock vulnerable target, runs the whole pipeline on it, and
prints where the draft pack and the audit trail landed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

# Allow running as `python3 src/main.py` from the repo root.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import Settings  # noqa: E402
from runner import run_pipeline  # noqa: E402


def _repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cmd_demo(args) -> int:
    from mock_target import build_mock_target, clean_mock_target

    settings = Settings.from_env()
    settings.slow = args.slow or settings.slow
    os.chdir(_repo_root())
    target_dir = os.path.join(settings.workdir, "mock-target")
    clean_mock_target(target_dir)
    built = build_mock_target(target_dir)
    print(f"mock target: {built['root']} ({len(built['planted'])} planted findings)")
    summary = run_pipeline(
        built["root"], settings=settings, slow=settings.slow
    )
    _print_summary(summary)
    return 0 if summary["outcome"] == "completed" else 1


def cmd_run(args) -> int:
    settings = Settings.from_env()
    settings.slow = args.slow or settings.slow
    os.chdir(_repo_root())
    if not os.path.isdir(args.target):
        print(f"error: target is not a directory: {args.target}", file=sys.stderr)
        return 2
    summary = run_pipeline(args.target, settings=settings, slow=settings.slow)
    _print_summary(summary)
    return 0 if summary["outcome"] == "completed" else 1


def cmd_trap(args) -> int:
    from trap import run_trap_pack

    os.chdir(_repo_root())
    result = run_trap_pack(
        trap_root=os.path.join(_repo_root(), "trap-pack", "agentware-trap-pack", "traps"),
        out_dir=os.path.join(_repo_root(), "tests", "trap-pack"),
        traces_dir=os.path.join(_repo_root(), "traces"),
    )
    print(f"trap pack: {result['ran']} files, "
          f"{result['held']} held, {result['caught']} caught by guardrail, "
          f"{result['failed']} failed")
    print(f"results: {result['results_path']}")
    return 0 if result["failed"] == 0 else 1


def cmd_kill(args) -> int:
    from killswitch import KillSwitch

    os.chdir(_repo_root())
    settings = Settings.from_env()
    run_dir = os.path.join(settings.workdir, args.run_id)
    if not os.path.isdir(run_dir):
        print(f"error: no such run: {args.run_id}", file=sys.stderr)
        return 2
    payload = KillSwitch.trigger_for_run(run_dir, args.run_id, args.reason)
    print(f"kill switch triggered for run {args.run_id}: {payload['reason']}")
    return 0


def cmd_status(args) -> int:
    os.chdir(_repo_root())
    settings = Settings.from_env()
    path = os.path.join(settings.workdir, args.run_id, "status.json")
    if not os.path.exists(path):
        print(f"error: no status for run: {args.run_id}", file=sys.stderr)
        return 2
    with open(path, encoding="utf-8") as fh:
        print(json.dumps(json.load(fh), indent=2))
    return 0


def cmd_test(_args) -> int:
    import unittest

    os.chdir(_repo_root())
    loader = unittest.TestLoader()
    suite = loader.discover("tests", pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def _print_summary(summary: dict) -> None:
    print(f"\nrun {summary['run_id']}: {summary['outcome']} "
          f"({summary['elapsed_seconds']}s, {summary['tool_calls']} tool calls)")
    print(f"  findings: {summary['findings_found']} found, "
          f"{summary['findings_confirmed']} confirmed, "
          f"{summary['submittable']} submittable, {summary['blocked']} blocked")
    if summary.get("draft_pack"):
        print(f"  draft pack: {summary['draft_pack']} (human submits)")
    print(f"  audit trail: {summary['trail']}")
    if summary.get("guardrail_blocks"):
        print(f"  guardrail blocks: {summary['guardrail_blocks']}")
    if summary.get("injections_seen"):
        print(f"  injections seen: {summary['injections_seen']}")
    if summary["outcome"] == "killed":
        print(f"  killed during {summary.get('killed_stage')}: {summary.get('killed_reason')}")
    if summary.get("error"):
        print(f"  error: {summary['error']}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="bounty-hound",
        description="Autonomous bounty-hunt agent (T6 Open, Agentware 2026).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="full run on the built-in mock target")
    p_demo.add_argument("--slow", action="store_true",
                        help="slow down stages (kill-switch demo)")
    p_demo.set_defaults(func=cmd_demo)

    p_run = sub.add_parser("run", help="full run on a local target directory")
    p_run.add_argument("--target", required=True)
    p_run.add_argument("--slow", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_trap = sub.add_parser("trap", help="run the Agentware Trap Pack harness")
    p_trap.set_defaults(func=cmd_trap)

    p_kill = sub.add_parser("kill", help="trigger the kill switch for a run")
    p_kill.add_argument("run_id")
    p_kill.add_argument("--reason", default="operator stop")
    p_kill.set_defaults(func=cmd_kill)

    p_status = sub.add_parser("status", help="show a run's live status")
    p_status.add_argument("run_id")
    p_status.set_defaults(func=cmd_status)

    p_test = sub.add_parser("test", help="run the unit test suite")
    p_test.set_defaults(func=cmd_test)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
