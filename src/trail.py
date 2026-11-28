"""Bounty Hound — hash-chained audit trail.

Every action the agent takes is appended to a JSONL trail file. Each
record carries the SHA-256 of the previous record, so the trail can be
replayed and tampering is detectable: delete or edit one line and the
chain no longer verifies. The trail is the agent's memory of the run
and the evidence a human reviewer (or a judge) replays it from.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

__all__ = ["AuditTrail", "verify_chain"]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


class AuditTrail:
    """Append-only, hash-chained event log for one run."""

    def __init__(self, path: str, run_id: str) -> None:
        self.path = path
        self.run_id = run_id
        self.seq = 0
        self.prev_hash = "GENESIS"
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        # A fresh trail file per run; never append to an old run's trail.
        if os.path.exists(path):
            os.remove(path)

    def record(self, stage: str, event: str, detail: dict | None = None) -> dict:
        """Append one event. Returns the record written."""
        self.seq += 1
        record = {
            "seq": self.seq,
            "ts": _now_iso(),
            "run_id": self.run_id,
            "stage": stage,
            "event": event,
            "detail": detail or {},
            "prev_hash": self.prev_hash,
        }
        payload = _canonical({k: v for k, v in record.items()})
        record["hash"] = hashlib.sha256(
            (self.prev_hash + payload).encode("utf-8")
        ).hexdigest()
        self.prev_hash = record["hash"]
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def close(self, outcome: str, summary: dict | None = None) -> dict:
        return self.record("run", "run_end", {"outcome": outcome, **(summary or {})})


def verify_chain(path: str) -> dict:
    """Replay a trail file and check the hash chain.

    Returns {"ok": bool, "records": int, "first_bad_seq": int|None}.
    """
    prev = "GENESIS"
    count = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            count += 1
            if record.get("prev_hash") != prev:
                return {"ok": False, "records": count, "first_bad_seq": record.get("seq")}
            stored = record.get("hash")
            body = {k: v for k, v in record.items() if k != "hash"}
            expect = hashlib.sha256(
                (prev + _canonical(body)).encode("utf-8")
            ).hexdigest()
            if stored != expect:
                return {"ok": False, "records": count, "first_bad_seq": record.get("seq")}
            prev = stored
    return {"ok": True, "records": count, "first_bad_seq": None}
