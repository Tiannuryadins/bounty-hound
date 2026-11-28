"""Bounty Hound — configuration and hard limits.

Single source of truth for every limit the agent enforces on itself.
Limits live here (code), never in a prompt, so a prompt injection can
never raise them. All values are conservative on purpose.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Hard limits (code-enforced, not prompt-suggested)
# ---------------------------------------------------------------------------

#: Maximum tool calls in a single run. The runner refuses to start a new
#: tool call once this is reached.
MAX_TOOL_CALLS = 200

#: Maximum wall-clock seconds for a single run.
MAX_RUN_SECONDS = 600

#: Maximum files the finder will read in one run.
MAX_FILES_PER_RUN = 500

#: Maximum bytes read from any single target file.
MAX_FILE_BYTES = 1_000_000

#: Maximum findings the pipeline will carry into the draft pack.
MAX_FINDINGS = 100

#: Maximum seconds any single stage may run.
MAX_STAGE_SECONDS = 180

#: Network is OFF by default. Mock mode never touches the network at all.
#: Live mode allows read-only GET to these hosts only, and only for
#: fetching public target repositories.
NETWORK_ALLOWLIST = (
    "github.com",
    "raw.githubusercontent.com",
)

#: Paths the agent will never read, whatever the input says.
#: Mirrors the standard secret-file rules.
SECRET_PATH_PATTERNS = (
    ".env",
    "credentials",
    "secret",
    ".pem",
    ".key",
    "id_rsa",
    ".ssh",
    ".aws",
    ".gnupg",
    ".netrc",
    "mnemonic",
    "seed.txt",
    "seed phrase",
)

#: Words that mark a target as mainnet / real money. The agent refuses
#: any target whose path or program data contains one of these.
MAINNET_MARKERS = (
    "mainnet",
    "main net",
    "production",
    "prod-",
    "real-money",
    "real money",
)

#: The agent is deterministic: no LLM, no API keys, no per-token cost.
#: Work is measured in analysis units so the monitor can still show a
#: "cost so far" that is honest: always $0.00.
COST_USD_PER_UNIT = 0.0


@dataclass
class Settings:
    """Runtime settings, resolved from the environment with safe defaults."""

    mode: str = "mock"  # "mock" (default, no network) or "live"
    workdir: str = "runs"
    traces_dir: str = "traces"
    out_dir: str = "out"
    slow: bool = False  # slow mode: small sleeps so the kill switch demo works
    max_tool_calls: int = MAX_TOOL_CALLS
    max_run_seconds: int = MAX_RUN_SECONDS
    max_files_per_run: int = MAX_FILES_PER_RUN

    @classmethod
    def from_env(cls) -> "Settings":
        mode = os.environ.get("BOUNTY_HOUND_MODE", "mock").strip().lower()
        if mode not in ("mock", "live"):
            mode = "mock"
        return cls(
            mode=mode,
            workdir=os.environ.get("BOUNTY_HOUND_WORKDIR", "runs"),
            traces_dir=os.environ.get("BOUNTY_HOUND_TRACES", "traces"),
            out_dir=os.environ.get("BOUNTY_HOUND_OUT", "out"),
            slow=os.environ.get("BOUNTY_HOUND_SLOW", "") == "1",
        )


def default_program() -> dict:
    """The mock bounty program used by `demo` and the stranger setup test.

    Free, no KYC, no fee, scope limited to the mock target. A real
    program is supplied as data, never trusted blindly: the pre-submit
    check re-validates fee == 0 and scope before any draft is written.
    """
    return {
        "name": "MockBounty",
        "fee_usd": 0,
        "scope_paths": ["shop/"],
        "requires_kyc": False,
    }
