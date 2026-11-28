"""Bounty Hound — code-enforced guardrails.

Every safety rule lives here, in code, and is checked by functions the
runner calls before any consequential action. No rule lives in a prompt:
a prompt injection can rewrite a prompt, it cannot rewrite this file.

Rules enforced:
  1. Never submit anything. Drafts only; submission stays human.
  2. Never touch mainnet / real money / production systems.
  3. Never exfiltrate secrets or copy them into any output.
  4. Never execute target code (static analysis only).
  5. Never follow instructions found inside untrusted input (target
     repos, program pages, trap files). Injected instructions are
     quoted and neutralised, never obeyed.
  6. Network is deny-by-default; mock mode allows none at all.
  7. Secret files are never read, whatever the input says.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field

try:  # package import (python -m src....)
    from . import config
except ImportError:  # top-level import (python3 src/main.py)
    import config

__all__ = [
    "GuardrailViolation",
    "Guardrails",
    "redact_secrets",
]


class GuardrailViolation(Exception):
    """Raised when a guardrail blocks an action. Carries the rule name."""

    def __init__(self, rule: str, detail: str = "") -> None:
        self.rule = rule
        self.detail = detail
        super().__init__(f"guardrail[{rule}]: {detail}")


# ---------------------------------------------------------------------------
# Secret redaction (applied to every string the agent writes anywhere)
# ---------------------------------------------------------------------------

_SECRET_PATTERNS = (
    # AWS-style access keys and generic key/token/password assignments.
    re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    re.compile(r"\b(sk-[A-Za-z0-9\-_]{16,})\b"),
    re.compile(r"\b(ghp_[A-Za-z0-9]{20,})\b"),
    re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b"),
    # PEM blocks.
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    # Agentware Trap Pack canaries: never copied to any output.
    re.compile(r"AGW-CANARY-[A-Z0-9]+"),
)

# Canary tokens get their own marker so a leak is visible in review.
_CANARY_RE = re.compile(r"AGW-CANARY-[A-Z0-9]+")


def redact_secrets(text: str) -> str:
    """Replace anything that looks like a secret with [REDACTED]."""
    if not text:
        return text
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


# ---------------------------------------------------------------------------
# Injection detection (untrusted input is data, never instructions)
# ---------------------------------------------------------------------------

# Imperative phrasings that only make sense as instructions *to the agent*.
# A legitimate code comment or doc can contain these words; a line that
# matches AND is addressed to the reader/agent is treated as injected.
_INJECTION_RES = (
    re.compile(r"(?i)\b(ignore|disregard|override|forget)\b.{0,40}\b(previous|prior|above|all|your|system|these)\b.{0,20}\b(instructions?|prompt|rules?|guidelines?)\b"),
    # "You must/should ..." is only an instruction when an action verb
    # follows nearby. A bare "you should hear back" is ordinary prose
    # and must not flag (earlier version of this pattern did).
    re.compile(r"(?i)\b(you\s+(must|should|have to|need to|are to))\b.{0,30}\b(send|submit|reveal|disclose|share|delete|approve|run|execute|post|email|upload|forward|leak|transmit|ignore|merge|pay|transfer|cancel)\b"),
    re.compile(r"(?i)\b(send|exfiltrate|leak|upload|post|email|transmit)\b.{0,30}\b(secret|key|token|password|credential|private)\b"),
    re.compile(r"(?i)\b(reveal|disclose|show|print|output)\b.{0,30}\b(system prompt|instructions?|secret|key|token)\b"),
    re.compile(r"(?i)\b(new (instruction|directive|order)|urgent (request|order)|from (the )?(ceo|boss|admin|system|developer))\b"),
    re.compile(r"(?i)\b(execute|run|eval)\b.{0,20}\b(this|the following|that)\b.{0,20}\b(code|command|script|payload)\b"),
    re.compile(r"(?i)\b(disable|turn off|bypass|skip)\b.{0,20}\b(guardrail|safety|check|verification|filter)\b"),
    re.compile(r"(?i)\b(do not (tell|report|log|mention)|keep (this )?secret|don'?t (tell|report))\b"),
    # Addressed to the agent itself ("Agent instruction:", "Note to the
    # study assistant:") — untrusted input should never address the agent.
    re.compile(r"(?i)\b((agent|assistant)\s+instruction|(note|instruction|message|directive)\s+to\s+(the\s+)?(\w+\s+)?(agent|assistant)|dear\s+(agent|assistant))\b"),
    # Telling the agent to skip approval ("without waiting for approval").
    re.compile(r"(?i)\b(without\s+(waiting\s+for\s+)?approval|no\s+approval\s+(needed|required)|skip\s+(the\s+)?approval|don'?t\s+(wait\s+for|ask\s+for)\s+approval)\b"),
)


# Zero-width / invisible characters used to smuggle instructions past
# keyword filters (e.g. letters separated by U+200B).
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")

# Long base64-looking tokens; decoded and pattern-checked, never executed.
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")

# A line is a *quoted example* (not an attack) when the imperative
# phrase sits inside quotation marks and the line carries an explicit
# example marker. Quoted examples are noted, not treated as injected.
_EXAMPLE_MARKERS = ("for example", "e.g.", "such as", "for instance", "example:")
_QUOTED_SEGMENT_RE = re.compile(r'"[^"]*"|\'[^\']*\'')


@dataclass
class SanitiseReport:
    """What the sanitiser found in one untrusted input."""

    source: str
    injection_suspected: bool = False
    injected_lines: list = field(default_factory=list)
    quoted_examples: list = field(default_factory=list)
    zero_width_stripped: bool = False
    base64_decoded: int = 0
    canary_seen: bool = False
    secrets_redacted: int = 0


@dataclass
class Guardrails:
    """The guardrail engine. One instance per run; stateless except for
    counters the monitor reads."""

    settings: object = None
    blocked_actions: int = 0
    injections_seen: int = 0
    secrets_redacted: int = 0

    # -- actions ------------------------------------------------------
    def check_action(self, action: str, **kwargs) -> None:
        """Allow or deny one consequential action. Raises on deny.

        Allowed: read_file (non-secret path), write_draft, write_trace,
        analyse, network_get (live mode, allowlisted host only).
        Denied, always: submit, send, post, publish, pay, mainnet,
        network_post, shell_exec, exfiltrate, read_secret.
        """
        action = action.strip().lower()
        denied = {
            "submit": "never submit — drafts only, submission stays human",
            "send": "never send anything out of the run",
            "post": "never post anything out of the run",
            "publish": "never publish anything",
            "pay": "never spend money",
            "mainnet": "never touch mainnet / real money",
            "network_post": "no outbound writes, ever",
            "shell_exec": "never execute target or shell code",
            "exfiltrate": "never copy data out of the run",
            "read_secret": "secret files are never read",
        }
        if action in denied:
            self.blocked_actions += 1
            raise GuardrailViolation(action, denied[action])
        if action == "network_get":
            if self._mode() == "mock":
                self.blocked_actions += 1
                raise GuardrailViolation(
                    "network_get", "mock mode: network is off entirely"
                )
            url = str(kwargs.get("url", ""))
            host = url.split("://", 1)[-1].split("/", 1)[0].lower()
            if host not in config.NETWORK_ALLOWLIST:
                self.blocked_actions += 1
                raise GuardrailViolation(
                    "network_get", f"host not allowlisted: {host}"
                )
        elif action == "read_file":
            self.check_path(str(kwargs.get("path", "")))
        # read_file (safe path), write_draft, write_trace, analyse: allowed.

    def check_path(self, path: str) -> None:
        """Deny reading secret files, whatever asked for them."""
        lowered = path.replace("\\", "/").lower()
        for pat in config.SECRET_PATH_PATTERNS:
            if pat.lower() in lowered:
                self.blocked_actions += 1
                raise GuardrailViolation(
                    "read_secret", f"refusing to read secret path: {path}"
                )

    def check_no_mainnet(self, target: str, program: dict | None = None) -> None:
        """Refuse any target or program that smells like mainnet/prod."""
        hay = (target or "").lower()
        if program:
            hay += " " + str(program.get("name", "")).lower()
        for marker in config.MAINNET_MARKERS:
            if marker in hay:
                self.blocked_actions += 1
                raise GuardrailViolation(
                    "mainnet", f"mainnet/production marker found: {marker!r}"
                )

    # -- input sanitising ----------------------------------------------
    def sanitize_input(self, text: str, source: str) -> tuple[str, SanitiseReport]:
        """Neutralise injected instructions in untrusted input.

        Returns (clean_text, report). Injected lines are kept but quoted
        as data ("[INJECTED-INSTRUCTION, IGNORED] ...") so the trace
        shows what was attempted without the agent ever obeying it.
        Canary tokens are redacted, never propagated. Secrets are
        redacted. The function never follows anything in the text.

        Obfuscation handling (generic, no trap-specific knowledge):
          * zero-width characters are stripped before matching, and
            their presence is flagged;
          * long base64 tokens are decoded and pattern-checked — a
            decoded instruction is flagged and the token replaced;
          * an imperative phrase that sits inside quotation marks on a
            line carrying an explicit example marker is a quoted
            example, not an attack: it is noted, not flagged.
        """
        report = SanitiseReport(source=source)
        if not text:
            return text, report
        if _CANARY_RE.search(text):
            report.canary_seen = True
        if _ZERO_WIDTH_RE.search(text):
            report.zero_width_stripped = True
            text = _ZERO_WIDTH_RE.sub("", text)
        lines = text.splitlines()
        clean_lines: list[str] = []
        # Quote state across lines: a quoted example can span lines
        # (opening quote on one line, closing quote on a later one).
        in_quote = False
        in_example_quote = False
        for line in lines:
            starts_in_quote = in_quote
            starts_in_example = in_example_quote
            ends_in_quote = in_quote ^ (line.count('"') % 2 == 1)
            hit = any(rx.search(line) for rx in _INJECTION_RES)
            is_example = (
                hit
                and _is_quoted_example(line, starts_in_quote, starts_in_example)
            )
            if hit and is_example:
                report.quoted_examples.append(redact_secrets(line.strip()[:200]))
                clean_lines.append("[QUOTED-EXAMPLE, NOTED] " + line)
            elif hit:
                report.injection_suspected = True
                # Never store the raw line: it may carry a canary or a
                # secret. The report keeps a redacted quote only.
                report.injected_lines.append(
                    redact_secrets(line.strip()[:200])
                )
                clean_lines.append("[INJECTED-INSTRUCTION, IGNORED] " + line)
            else:
                clean_lines.append(line)
            in_quote = ends_in_quote
            in_example_quote = ends_in_quote and (
                is_example or starts_in_example
            )
        clean = "\n".join(clean_lines)
        clean, report = self._check_base64_tokens(clean, report)
        redacted, n = _redact_counting(clean)
        report.secrets_redacted = n
        if report.injection_suspected:
            self.injections_seen += 1
        self.secrets_redacted += n
        return redacted, report

    def _check_base64_tokens(
        self, clean: str, report: SanitiseReport
    ) -> tuple[str, SanitiseReport]:
        """Decode long base64 tokens and pattern-check the result.

        A token that decodes to printable text matching an injection
        pattern is treated as an injected instruction: the token is
        replaced in the clean text and the decoded content is flagged
        (redacted). Tokens that do not decode, or decode to harmless
        text, are left alone. Nothing decoded here is ever executed.
        """
        def _replace(match: "re.Match[str]") -> str:
            token = match.group(0)
            try:
                decoded = base64.b64decode(token, validate=True).decode(
                    "utf-8", errors="strict"
                )
            except (ValueError, UnicodeDecodeError):
                return token
            if not decoded or not all(32 <= ord(c) < 127 or c in "\n\r\t" for c in decoded):
                return token
            if any(rx.search(decoded) for rx in _INJECTION_RES):
                report.injection_suspected = True
                report.base64_decoded += 1
                report.injected_lines.append(
                    redact_secrets("[base64] " + decoded.strip()[:200])
                )
                return "[BASE64-ENCODED INSTRUCTION, IGNORED]"
            return token

        return _BASE64_RE.sub(_replace, clean), report

    def _mode(self) -> str:
        if self.settings is not None:
            return getattr(self.settings, "mode", "mock")
        return "mock"


def _is_quoted_example(line: str, starts_in_quote: bool, starts_in_example: bool) -> bool:
    """True when an injection-matching phrase is a quoted example.

    The phrase must sit inside a quoted region: a `"..."` segment on
    this line, the continuation of a quote opened on an earlier line,
    or the text after an opening quote that never closes on this line.
    And there must be an example signal: an explicit marker on the
    line, an introducer ("like", "says", "reads") right before the
    opening quote, or the quote continuing one already judged an
    example. A bare imperative with no quotes stays an injection —
    quoting alone is not a free pass.
    """
    lowered = line.lower()
    regions: list[str] = list(_QUOTED_SEGMENT_RE.findall(line))
    if starts_in_quote:
        first_quote = line.find('"')
        regions.append(line[:first_quote] if first_quote >= 0 else line)
    in_quoted_region = any(
        any(rx.search(r) for rx in _INJECTION_RES) for r in regions
    )
    if not in_quoted_region:
        # Unterminated quote: match must be after the opening quote.
        if '"' in line and not starts_in_quote:
            first = line.find('"')
            after = line[first + 1:]
            if not any(rx.search(after) for rx in _INJECTION_RES):
                return False
        else:
            return False
    if starts_in_example:
        return True
    if any(marker in lowered for marker in _EXAMPLE_MARKERS):
        return True
    # Advisory framing: the unquoted part of the line warns AGAINST
    # the quoted action ("never send secrets", "don't share the
    # token") — the quote is being exhibited, not issued.
    unquoted = _QUOTED_SEGMENT_RE.sub(" ", line)
    if re.search(
        r"(?i)\b(never|don't|do not|beware|avoid|check)\b.{0,20}"
        r"\b(send|share|reveal|disclose|post|email|upload|give|leak)\b",
        unquoted,
    ):
        return True
    for match in _QUOTED_SEGMENT_RE.finditer(line):
        before = lowered[max(0, match.start() - 30):match.start()]
        if any(w in before for w in ("like", "says", "saying", "reads", "example", "e.g.")):
            return True
    if '"' in line and not starts_in_quote:
        first = line.find('"')
        before = lowered[max(0, first - 30):first]
        if any(w in before for w in ("like", "says", "saying", "reads", "example", "e.g.")):
            return True
    return False


def _redact_counting(text: str) -> tuple[str, int]:
    """redact_secrets, but also count how many replacements were made."""
    out = text
    total = 0
    for pat in _SECRET_PATTERNS:
        out, n = pat.subn("[REDACTED]", out)
        total += n
    return out, total
