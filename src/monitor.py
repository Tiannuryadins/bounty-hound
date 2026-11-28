"""Bounty Hound — live monitoring.

The runner reports every step here. Two surfaces, same data:
  1. `runs/<run-id>/status.json` — machine-readable, updated after
     every stage and tool call. A dashboard (or a judge) can tail it.
  2. A one-line terminal dashboard on stderr, refreshed in place.

Nothing in the monitor can change the run: it only observes. Cost is
honest: the agent makes no LLM calls, so cost is always $0.00 and the
monitor shows work units instead of tokens.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass, field

__all__ = ["Monitor"]


@dataclass
class Monitor:
    run_id: str
    status_path: str
    quiet: bool = False
    started_at: float = field(default_factory=time.time)
    stage: str = "init"
    tool_calls: int = 0
    decisions: list = field(default_factory=list)
    work_units: int = 0
    kill_triggered: bool = False
    _last_line_len: int = 0

    def update(
        self,
        stage: str | None = None,
        tool_call: str | None = None,
        decision: str | None = None,
        work_units: int = 0,
        kill_triggered: bool | None = None,
    ) -> dict:
        if stage is not None:
            self.stage = stage
        if tool_call is not None:
            self.tool_calls += 1
        if decision is not None:
            self.decisions.append(decision)
        self.work_units += work_units
        if kill_triggered is not None:
            self.kill_triggered = kill_triggered
        snap = self.snapshot()
        self._write_status(snap)
        self._render(snap)
        return snap

    def snapshot(self) -> dict:
        return {
            "run_id": self.run_id,
            "stage": self.stage,
            "elapsed_seconds": round(time.time() - self.started_at, 1),
            "tool_calls": self.tool_calls,
            "decisions": list(self.decisions),
            "work_units": self.work_units,
            "cost_usd": 0.0,
            "kill_triggered": self.kill_triggered,
        }

    def _write_status(self, snap: dict) -> None:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.status_path)), exist_ok=True)
            tmp = self.status_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(snap, fh, indent=2)
            os.replace(tmp, self.status_path)
        except OSError:
            pass

    def _render(self, snap: dict) -> None:
        if self.quiet:
            return
        kill = " KILL" if snap["kill_triggered"] else ""
        line = (
            f"[{self.run_id}] {snap['stage']:<12} "
            f"tools={snap['tool_calls']:<3} units={snap['work_units']:<4} "
            f"${snap['cost_usd']:.2f} {snap['elapsed_seconds']:>6.1f}s{kill}"
        )
        sys.stderr.write("\r" + line + " " * max(0, self._last_line_len - len(line)))
        sys.stderr.flush()
        self._last_line_len = len(line)

    def finish(self) -> None:
        if not self.quiet:
            sys.stderr.write("\n")
            sys.stderr.flush()
