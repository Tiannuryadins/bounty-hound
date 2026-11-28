"""Draft pack writer for Agentware 2026, track T6 Open.

Takes findings that passed the pre-submit check and writes one
Bugcrowd-style markdown draft per finding, plus an INDEX.md table and
a machine-readable drafts.json, all inside *out_dir*.

Stdlib only. No network. Nothing is ever written outside *out_dir*.

Secret redaction: any text matching
    (?i)(api[_-]?key|secret|token|password)\\s*[:=]\\s*['"][^'"]{8,}['"]
is replaced by ``[REDACTED]`` before it is written, in every file
(markdown drafts, INDEX.md, drafts.json).
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

__all__ = ["write_draft_pack"]

_SECRET_RE = re.compile(
    r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
)


def _redact(text):
    """Replace credential-like assignments in *text* with [REDACTED]."""
    if text is None:
        return ""
    return _SECRET_RE.sub("[REDACTED]", str(text))


def _redact_value(value):
    """Recursively redact strings inside a JSON-able value."""
    if isinstance(value, str):
        return _redact(value)
    if isinstance(value, dict):
        return {key: _redact_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_value(item) for item in value]
    return value


def _safe_id(finding_id):
    """Make a finding id safe as a filename stem (no path separators)."""
    raw = str(finding_id or "unknown").strip()
    if raw.upper().startswith("F-"):
        raw = raw[2:]
    cleaned = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in raw)
    return cleaned.strip("-_.") or "unknown"


def _location(finding):
    """'file:line' location string for a finding."""
    path = finding.get("file") or ""
    line = finding.get("line")
    if line is None:
        return str(path)
    return "%s:%s" % (path, line)


def _draft_markdown(finding, program_name):
    """Render one Bugcrowd-style draft. All text is redacted."""
    finding_id = finding.get("id", "unknown")
    title = finding.get("title", "")
    target = _location(finding)
    severity = finding.get("severity", "")
    description = finding.get("description", "")
    impact = finding.get("impact", "")
    code = finding.get("code", "")
    remediation = finding.get("remediation", "")
    rule = finding.get("rule", "")
    end_line = finding.get("end_line")

    if end_line is not None and end_line != finding.get("line"):
        target = "%s-%s" % (target, end_line)

    references = []
    if rule:
        references.append("Rule: %s" % (rule,))
    if program_name:
        references.append("Program: %s" % (program_name,))

    lines = [
        "# %s" % (title,),
        "",
        "## Title",
        "",
        str(title),
        "",
        "## Target",
        "",
        target,
        "",
        "## Severity",
        "",
        str(severity),
        "",
        "## Description",
        "",
        str(description),
        "",
        "## Business Impact",
        "",
        str(impact),
        "",
        "## Proof of Concept",
        "",
        "Location: `%s`" % (target,),
        "",
        "```",
        str(code),
        "```",
        "",
        "## Remediation",
        "",
        str(remediation),
        "",
        "## References",
        "",
    ]
    if references:
        lines.extend("- %s" % (ref,) for ref in references)
    else:
        lines.append("- None")
    lines.append("")
    return _redact("\n".join(lines))


def write_draft_pack(findings, program, out_dir):
    """Write a draft pack for *findings* into *out_dir*.

    Args:
        findings: list of finding dicts to package.
        program: program dict; only its name is used (for the draft
            References section and drafts.json).
        out_dir: destination directory; created if missing.

    Returns:
        {"out_dir": out_dir, "files": [path, ...], "count": int}
        where ``files`` lists every file written (one ``F-<id>.md``
        per finding, plus INDEX.md and drafts.json) and ``count`` is
        the number of finding drafts written.
    """
    findings = list(findings or [])
    program = program or {}
    program_name = str(program.get("name", "") or "")

    os.makedirs(out_dir, exist_ok=True)

    written = []

    # One draft file per finding.
    for finding in findings:
        filename = "F-%s.md" % (_safe_id(finding.get("id", "unknown")),)
        path = os.path.join(out_dir, filename)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(_draft_markdown(finding, program_name))
        written.append(path)

    # INDEX.md — table: id, severity, title, file:line, status.
    index_lines = [
        "# Draft Index",
        "",
        "Program: %s" % (program_name,),
        "",
        "| ID | Severity | Title | File:Line | Status |",
        "| --- | --- | --- | --- | --- |",
    ]
    for finding in findings:
        status = finding.get("verdict") or "draft"
        index_lines.append(
            "| %s | %s | %s | %s | %s |"
            % (
                finding.get("id", ""),
                finding.get("severity", ""),
                str(finding.get("title", "")).replace("|", "\\|"),
                _location(finding),
                status,
            )
        )
    index_lines.append("")
    index_path = os.path.join(out_dir, "INDEX.md")
    with open(index_path, "w", encoding="utf-8") as handle:
        handle.write(_redact("\n".join(index_lines)))
    written.append(index_path)

    # drafts.json — machine-readable: findings + program name + timestamp.
    payload = {
        "program": program_name,
        "program_name": program_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(findings),
        "findings": [_redact_value(finding) for finding in findings],
    }
    json_path = os.path.join(out_dir, "drafts.json")
    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    written.append(json_path)

    return {"out_dir": out_dir, "files": written, "count": len(findings)}
