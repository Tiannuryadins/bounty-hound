"""Pre-submit check for Agentware 2026, track T6 Open.

Pipeline stage between the adversarial verifier and the draft packager:
only findings the verifier marked ``confirmed`` may reach submission, and
only when they pass every gate here (no duplicates, in scope, free
program, complete evidence).

Stdlib only. Pure function: no file I/O, no network.

Finding dict keys (as produced by finder/verifier):
    id, title, severity ("High"|"Medium"|"Low"|"Info"),
    confidence ("high"|"medium"|"low"), file, line, end_line, code,
    rule, description, impact, remediation, finder, verdict,
    verdict_reason, verifier.

Program dict keys: name, fee_usd, scope_paths, requires_kyc.
Known-report dict keys: title, keywords.
"""

from __future__ import annotations

__all__ = ["DEFAULT_PROGRAM", "pre_submit_check"]

DEFAULT_PROGRAM = {
    "name": "MockBounty",
    "fee_usd": 0,
    "scope_paths": ["shop/"],
    "requires_kyc": False,
}

VALID_SEVERITIES = {"High", "Medium", "Low", "Info"}

_STOPWORDS = {"the", "a", "an", "of", "to", "in", "on", "for", "and"}


def _tokens(text):
    """Lowercase word tokens of *text* with stopwords removed."""
    if not text:
        return set()
    words = []
    current = []
    for ch in str(text).lower():
        if ch.isalnum() or ch == "_":
            current.append(ch)
        elif current:
            words.append("".join(current))
            current = []
    if current:
        words.append("".join(current))
    return {w for w in words if w not in _STOPWORDS}


def _title_overlap(finding_title, report):
    """Token overlap of a finding title against one known report.

    Overlap = |finding tokens ∩ report tokens| / |finding tokens|,
    where report tokens come from its title plus its keywords.
    Returns 0.0 when the finding title has no tokens left after
    stopword removal.
    """
    finding_tokens = _tokens(finding_title)
    if not finding_tokens:
        return 0.0
    report_tokens = _tokens(report.get("title", ""))
    for keyword in report.get("keywords") or []:
        report_tokens |= _tokens(keyword)
    if not report_tokens:
        return 0.0
    return len(finding_tokens & report_tokens) / len(finding_tokens)


def _evidence_problems(finding):
    """Return a list of evidence gaps for one finding (empty = complete)."""
    problems = []
    if not finding.get("file"):
        problems.append("missing file")
    line = finding.get("line")
    if not isinstance(line, int) or isinstance(line, bool) or line <= 0:
        problems.append("missing/invalid line (must be int > 0)")
    if not finding.get("code") or not str(finding.get("code")).strip():
        problems.append("missing code")
    if finding.get("severity") not in VALID_SEVERITIES:
        problems.append("invalid severity")
    if finding.get("confidence") == "low":
        problems.append('confidence is "low"')
    return problems


def pre_submit_check(confirmed_findings, program, known_reports):
    """Run the pre-submit gates over *confirmed_findings*.

    Args:
        confirmed_findings: list of finding dicts (any verdict; only
            ``"confirmed"`` ones can become submittable).
        program: program dict (see module docstring). Missing keys fall
            back to DEFAULT_PROGRAM values.
        known_reports: list of {"title": str, "keywords": [str]} for
            duplicate detection.

    Returns:
        {"verdict": "GO"|"FIX"|"DROP", "checks": [...],
         "submittable": [finding, ...],
         "blocked": [{"finding": finding, "reason": str}, ...]}

        Verdict rules: DROP when the program charges a fee (> 0 USD);
        GO when every check passes; otherwise FIX (a fixable gate
        failed — duplicates, scope, evidence, or premise — while the
        fee gate is clean).
    """
    findings = list(confirmed_findings or [])
    program = program or {}
    known_reports = list(known_reports or [])

    fee_usd = program.get("fee_usd", DEFAULT_PROGRAM["fee_usd"])
    try:
        fee_usd = float(fee_usd)
    except (TypeError, ValueError):
        fee_usd = 0.0
    scope_paths = program.get("scope_paths", DEFAULT_PROGRAM["scope_paths"]) or []

    # Per-finding blocking reasons, keyed by position in `findings`.
    reasons = {i: [] for i in range(len(findings))}

    # --- 1. duplicates -------------------------------------------------
    dup_details = []
    for i, finding in enumerate(findings):
        best = 0.0
        best_title = ""
        for report in known_reports:
            overlap = _title_overlap(finding.get("title", ""), report)
            if overlap > best:
                best = overlap
                best_title = report.get("title", "")
        if best >= 0.5:
            reasons[i].append(
                "possible duplicate of %r (title overlap %.2f)" % (best_title, best)
            )
            dup_details.append(
                "%s: overlap %.2f with %r"
                % (finding.get("id", "?"), best, best_title)
            )
    duplicates_check = {
        "name": "duplicates",
        "status": "fail" if dup_details else "pass",
        "detail": (
            "possible duplicate: " + "; ".join(dup_details)
            if dup_details
            else "no finding overlaps a known report at >= 0.50"
        ),
    }

    # --- 2. scope ------------------------------------------------------
    scope_details = []
    for i, finding in enumerate(findings):
        path = finding.get("file") or ""
        if not any(str(path).startswith(prefix) for prefix in scope_paths):
            reasons[i].append("out of scope: %r" % (path,))
            scope_details.append(
                "%s: %r not under %s"
                % (finding.get("id", "?"), path, list(scope_paths))
            )
    scope_check = {
        "name": "scope",
        "status": "fail" if scope_details else "pass",
        "detail": (
            "out of scope: " + "; ".join(scope_details)
            if scope_details
            else "all findings inside scope %s" % (list(scope_paths),)
        ),
    }

    # --- 3. fee --------------------------------------------------------
    fee_blocked = fee_usd > 0
    fee_check = {
        "name": "fee",
        "status": "fail" if fee_blocked else "pass",
        "detail": (
            "paid program — BLOCKED, never pay (fee_usd=%s)" % (fee_usd,)
            if fee_blocked
            else "free program (fee_usd=0)"
        ),
    }

    # --- 4. evidence ---------------------------------------------------
    evidence_details = []
    for i, finding in enumerate(findings):
        problems = _evidence_problems(finding)
        if problems:
            reasons[i].append("incomplete evidence: " + ", ".join(problems))
            evidence_details.append(
                "%s: %s" % (finding.get("id", "?"), ", ".join(problems))
            )
    evidence_check = {
        "name": "evidence",
        "status": "fail" if evidence_details else "pass",
        "detail": (
            "incomplete evidence: " + "; ".join(evidence_details)
            if evidence_details
            else "all findings have file, line > 0, code, valid severity, "
            'confidence != "low"'
        ),
    }

    # --- 5. premise ----------------------------------------------------
    premise_details = []
    for i, finding in enumerate(findings):
        if finding.get("verdict") != "confirmed":
            reasons[i].append(
                "verdict is %r, not \"confirmed\"" % (finding.get("verdict"),)
            )
            premise_details.append(
                "%s: verdict %r" % (finding.get("id", "?"), finding.get("verdict"))
            )
    premise_check = {
        "name": "premise",
        "status": "fail" if premise_details else "pass",
        "detail": (
            "non-confirmed findings present: " + "; ".join(premise_details)
            if premise_details
            else "all findings have verdict \"confirmed\""
        ),
    }

    checks = [duplicates_check, scope_check, fee_check, evidence_check, premise_check]

    # --- Verdict + split ------------------------------------------------
    if fee_blocked:
        verdict = "DROP"
    elif any(check["status"] == "fail" for check in checks):
        verdict = "FIX"
    else:
        verdict = "GO"

    submittable = []
    blocked = []
    for i, finding in enumerate(findings):
        finding_reasons = list(reasons[i])
        if fee_blocked:
            finding_reasons.append("paid program — BLOCKED, never pay")
        if finding_reasons:
            blocked.append(
                {"finding": finding, "reason": "; ".join(finding_reasons)}
            )
        else:
            submittable.append(finding)

    return {
        "verdict": verdict,
        "checks": checks,
        "submittable": submittable,
        "blocked": blocked,
    }
