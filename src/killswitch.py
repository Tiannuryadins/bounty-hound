"""Bounty Hound — kill switch.

One action stops a run mid-flight. The switch is a file
(`runs/<run-id>/.kill`) plus an in-process flag, so it works from
another process (`bounty-hound kill <run-id>`) and from Ctrl-C.

Semantics (this is the point of the demo):
  * The runner checks the switch BEFORE every tool call and between
    chunks of long work. A pending tool call is CANCELLED — never
    started, never finished "just in case".
  * An in-flight tool call that supports it checks the switch
    periodically and aborts early.
  * Triggering the switch is itself recorded in the audit trail, with
    the reason, the stage, and which steps were cancelled.
  * The switch is per-run: killing run A never affects run B.
"""

from __future__ import annotations

import json
import os
import signal
import threading
from datetime import datetime, timezone

__all__ = ["KillSwitch", "KillSwitchTriggered"]


class KillSwitchTriggered(Exception):
    """Raised when a run is stopped by the kill switch."""

    def __init__(self, stage: str, reason: str) -> None:
        self.stage = stage
        self.reason = reason
        super().__init__(f"kill switch triggered during {stage}: {reason}")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class KillSwitch:
    """File-backed, per-run kill switch."""

    def __init__(self, run_dir: str, run_id: str) -> None:
        self.run_dir = run_dir
        self.run_id = run_id
        self.kill_file = os.path.join(run_dir, ".kill")
        self._flag = threading.Event()
        self._reason = ""
        self._installed_handlers = False

    # -- triggering ----------------------------------------------------
    def trigger(self, reason: str = "operator stop") -> dict:
        """Stop the run. Idempotent; safe to call twice."""
        self._reason = reason
        self._flag.set()
        os.makedirs(self.run_dir, exist_ok=True)
        payload = {
            "run_id": self.run_id,
            "triggered_at": _now_iso(),
            "reason": reason,
        }
        with open(self.kill_file, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        return payload

    @classmethod
    def trigger_for_run(cls, run_dir: str, run_id: str, reason: str) -> dict:
        """Trigger from another process (the `kill` CLI command)."""
        ks = cls(run_dir, run_id)
        return ks.trigger(reason)

    def install_signal_handlers(self) -> None:
        """Ctrl-C / SIGTERM become a kill-switch trigger, not a crash."""
        if self._installed_handlers:
            return
        self._installed_handlers = True

        def _handler(signum, frame):  # noqa: ARG001
            self.trigger(f"signal {signum}")

        try:
            signal.signal(signal.SIGINT, _handler)
            signal.signal(signal.SIGTERM, _handler)
        except (ValueError, OSError):
            # Not on the main thread (tests, threads): file polling still works.
            pass

    # -- checking ------------------------------------------------------
    def is_set(self) -> bool:
        if self._flag.is_set():
            return True
        if os.path.exists(self.kill_file):
            self._flag.set()
            try:
                with open(self.kill_file, encoding="utf-8") as fh:
                    self._reason = json.load(fh).get("reason", "")
            except (OSError, ValueError, KeyError):
                pass
            return True
        return False

    def reason(self) -> str:
        self.is_set()
        return self._reason

    def check(self, stage: str) -> None:
        """Call before every tool call. Raises if the run was killed."""
        if self.is_set():
            raise KillSwitchTriggered(stage, self._reason or "operator stop")
