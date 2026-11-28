"""Adversarial verifier for finder results (Agentware 2026, T6 Open).

Stdlib only, and deliberately independent of ``finder.py``: nothing is
imported from it. For every finding this module re-reads the target
file from disk, checks that the claimed line is really there and really
says what the finding claims, and then tries to prove the finding
wrong -- a literal argument, a list-form subprocess call, a
parameterised query, a value from the environment, or a test fixture
all turn a claim into a rejection. A finding is only ``confirmed``
when the re-read source itself shows the unsafe pattern.
"""

import ast
import os
import re

_SQL_WORD = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
_SENSITIVE_NAME = re.compile(r"key|token|secret|password|api_key", re.IGNORECASE)
_HAS_LETTER = re.compile(r"[A-Za-z]")
_HAS_DIGIT_OR_SYMBOL = re.compile(r"[0-9]|[^\w\s]")

# First argument of a call, captured loosely from the source line.
_CALL_ARG = re.compile(r"\(\s*(?P<arg>[^,\)]*)")


def _is_test_file(rel_file):
    parts = rel_file.replace("\\", "/").split("/")
    base = parts[-1]
    return (
        "tests" in parts
        or "test" in parts
        or base.startswith("test_")
        or base.endswith("_test.py")
        or base in ("conftest.py",)
    )


def _call_names_at_line(tree, lineno):
    """Dotted names of every Call node whose call starts on ``lineno``.

    Built from ``ast.unparse`` of the callee, which is a different
    resolution path from a hand-rolled import map: ``subprocess.run``
    unparses as itself, and ``from pickle import loads`` still shows
    up as the bare name ``loads``, which the per-rule checks handle.
    """
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.lineno == lineno:
            try:
                names.append(ast.unparse(node.func))
            except Exception:
                continue
    return names


def _arg_is_literal(line, func_name):
    """True if the first argument on the line looks like a literal."""
    match = re.search(
        r"\b" + re.escape(func_name) + r"\s*\(\s*(?P<arg>.+?)\s*\)\s*$", line
    )
    if not match:
        match = _CALL_ARG.search(line[line.find(func_name):])
        if not match:
            return False
    arg = match.group("arg").strip()
    return bool(
        arg.startswith(("'", '"', "b'", 'b"', "0", "1", "2", "3", "4",
                        "5", "6", "7", "8", "9", "-", "None", "True", "False"))
        or arg == ""
    )


def _check_eval_pickle(rule, line, call_names):
    wanted = ("eval", "exec") if rule == "PY-EVAL" else ("loads", "load")
    func = None
    for name in call_names:
        short = name.split(".")[-1]
        if short in wanted or name in wanted:
            func = short
            break
    if func is None:
        if not re.search(r"\b(eval|exec|loads?)\s*\(", line):
            return "rejected", (
                "Baris yang diklaim tidak memanggil eval/exec/pickle "
                "saat dibaca ulang dari disk."
            )
        func = "eval"
    if _arg_is_literal(line, func):
        return "rejected", (
            "Argumennya adalah literal saat dibaca ulang, jadi tidak ada "
            "input luar yang dievaluasi/deserialisasi."
        )
    if re.search(r"\b" + re.escape(func) + r"\s*\(\s*[A-Za-z_]", line) or re.search(
        r"\b" + re.escape(func) + r"\s*\(\s*f['\"]", line
    ):
        return "confirmed", (
            "Panggilan %s() terkonfirmasi pada baris ini dengan argumen "
            "variabel/f-string, bukan literal." % func
        )
    return "needs_validation", (
        "Panggilan %s() ada pada baris ini tetapi bentuk argumennya tidak "
        "dapat dipastikan dari baris itu saja." % func
    )


def _check_shell(line, call_names):
    joined = " ".join(call_names)
    if "os.system" in joined or "os.popen" in joined or re.search(
        r"\bos\.(system|popen)\s*\(", line
    ):
        return "confirmed", (
            "os.system()/os.popen() terkonfirmasi pada baris ini; keduanya "
            "selalu berjalan lewat shell."
        )
    if "subprocess" not in joined and "subprocess" not in line:
        return "rejected", (
            "Tidak ada panggilan subprocess pada baris ini saat dibaca ulang."
        )
    if "shell=True" in line.replace(" ", ""):
        return "confirmed", (
            "Panggilan subprocess terkonfirmasi dengan shell=True pada "
            "baris ini."
        )
    if re.search(r"subprocess\.\w+\s*\(\s*\[", line):
        return "rejected", (
            "Perintah berbentuk list dengan shell=False/absen, jadi aman "
            "dari injeksi shell."
        )
    if re.search(r"subprocess\.\w+\s*\(\s*f['\"]", line):
        return "confirmed", (
            "Perintah subprocess terkonfirmasi memakai f-string pada baris ini."
        )
    if re.search(r"subprocess\.\w+\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*[,\)]", line):
        return "confirmed", (
            "Perintah subprocess terkonfirmasi memakai variabel string "
            "pada baris ini."
        )
    if re.search(r"subprocess\.\w+\s*\(\s*['\"]", line):
        return "rejected", (
            "Perintahnya string literal tanpa shell=True, jadi tidak ada "
            "interpolasi variabel yang bisa diinjeksi."
        )
    return "needs_validation", (
        "Panggilan subprocess ada tetapi bentuk argumen perintahnya tidak "
        "dapat dipastikan dari baris ini saja."
    )


def _check_sql(line, call_names):
    if not _SQL_WORD.search(line):
        return "rejected", (
            "Baris ini tidak mengandung kata kunci SQL saat dibaca ulang."
        )
    if re.search(r'f["\']', line):
        return "confirmed", (
            "Query SQL terkonfirmasi dibangun dengan f-string yang "
            "menginterpolasi nilai pada baris ini."
        )
    if ".format(" in line:
        return "confirmed", (
            "Query SQL terkonfirmasi dibangun dengan .format() pada baris ini."
        )
    if "%" in line and ("?" in line or "%s" in line):
        return "rejected", (
            "Query memakai placeholder ? atau %s, jadi berparameter dan aman."
        )
    if re.search(r"%\s*\(?\s*[A-Za-z_]", line):
        return "confirmed", (
            "Query SQL terkonfirmasi dibangun dengan operator % dan "
            "variabel, tanpa placeholder."
        )
    if "?" in line or "%s" in line:
        return "rejected", (
            "Query memakai placeholder parameter, jadi berparameter dan aman."
        )
    return "needs_validation", (
        "Baris ini mengandung SQL tetapi cara nilai disisipkan tidak dapat "
        "dipastikan dari baris itu saja."
    )


def _check_secret(line):
    if "os.environ" in line or "getenv" in line:
        return "rejected", (
            "Nilai dibaca dari environment, bukan hardcoded di source."
        )
    match = re.search(
        r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"](?P<value>[^'\"]+)['\"]",
        line,
    )
    if not match:
        return "rejected", (
            "Baris ini bukan assignment string literal saat dibaca ulang."
        )
    name, value = match.group("name"), match.group("value")
    if not _SENSITIVE_NAME.search(name):
        return "rejected", (
            "Nama variabel '%s' tidak menandakan credential." % name
        )
    if len(value) < 16:
        return "rejected", (
            "Nilai literal hanya %d karakter, di bawah ambang 16 untuk "
            "secret hardcoded." % len(value)
        )
    if not (_HAS_LETTER.search(value) and _HAS_DIGIT_OR_SYMBOL.search(value)):
        return "rejected", (
            "Nilai literal tidak campuran huruf dan angka/simbol, jadi "
            "tidak menyerupai secret."
        )
    return "confirmed", (
        "Assignment terkonfirmasi: variabel '%s' memegang string literal "
        "%d karakter campuran huruf dan angka/simbol." % (name, len(value))
    )


def _check_weak_hash(line, call_names):
    joined = " ".join(call_names)
    if "md5" in joined or "sha1" in joined:
        func = "md5" if "md5" in joined else "sha1"
        return "confirmed", (
            "Panggilan hashlib.%s() terkonfirmasi pada baris ini." % func
        )
    if "sha256" in line or "sha512" in line:
        return "rejected", (
            "Yang dipakai adalah sha256/sha512, bukan md5/sha1."
        )
    if re.search(r"\b(md5|sha1)\s*\(", line):
        return "confirmed", (
            "Panggilan md5()/sha1() terkonfirmasi pada baris ini."
        )
    return "rejected", (
        "Tidak ada panggilan md5()/sha1() pada baris ini saat dibaca ulang."
    )


def _check_weak_random(line, call_names):
    joined = " ".join(call_names)
    if "secrets." in line:
        return "rejected", (
            "Yang dipakai adalah modul secrets, bukan random."
        )
    if not re.search(r"\brandom\.(random|choice|randint|randrange)\s*\(", line):
        if "random" not in joined:
            return "rejected", (
                "Tidak ada panggilan random.* pada baris ini saat dibaca ulang."
            )
    target = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
    if target and _SENSITIVE_NAME.search(target.group(1)):
        return "confirmed", (
            "Nilai random terkonfirmasi dipakai untuk variabel '%s' yang "
            "menandakan credential." % target.group(1)
        )
    if target:
        return "rejected", (
            "Nilai random dipakai untuk '%s', bukan untuk nama yang "
            "menandakan credential." % target.group(1)
        )
    return "needs_validation", (
        "Panggilan random ada tetapi nama nilai yang dihasilkannya tidak "
        "terlihat pada baris ini."
    )


def _check_http(line):
    if "verify=False" in line.replace(" ", ""):
        return "confirmed", (
            "Panggilan requests terkonfirmasi dengan verify=False pada "
            "baris ini."
        )
    if "http://" in line:
        return "confirmed", (
            "URL http:// (bukan https) terkonfirmasi pada baris ini."
        )
    if "https://" in line:
        return "rejected", (
            "URL pada baris ini sudah https dan verifikasi tidak dimatikan."
        )
    return "rejected", (
        "Tidak ada verify=False maupun URL http:// pada baris ini."
    )


_CHECKERS = {
    "PY-EVAL": lambda line, names: _check_eval_pickle("PY-EVAL", line, names),
    "PY-PICKLE": lambda line, names: _check_eval_pickle("PY-PICKLE", line, names),
    "PY-SHELL": _check_shell,
    "PY-SQL": _check_sql,
    "PY-HARDCODED-SECRET": lambda line, names: _check_secret(line),
    "PY-WEAK-HASH": _check_weak_hash,
    "PY-WEAK-RANDOM": _check_weak_random,
    "PY-HTTP": lambda line, names: _check_http(line),
}


def verify(target_root: str, findings: list[dict]) -> list[dict]:
    """Re-verify each finding against the source re-read from disk."""
    results = []
    file_cache = {}

    def _load(rel_file):
        if rel_file in file_cache:
            return file_cache[rel_file]
        path = os.path.join(target_root, rel_file)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            file_cache[rel_file] = None
            return None
        entry = (text.splitlines(), text)
        file_cache[rel_file] = entry
        return entry

    for finding in findings:
        checked = dict(finding)
        checked["verifier"] = "verifier"
        rel_file = finding.get("file", "")
        lineno = finding.get("line", 0)
        rule = finding.get("rule", "")

        loaded = _load(rel_file)
        if loaded is None:
            checked["verdict"] = "rejected"
            checked["verdict_reason"] = (
                "File %s tidak ditemukan saat dibaca ulang dari disk." % rel_file
            )
            results.append(checked)
            continue
        lines, text = loaded
        if not isinstance(lineno, int) or lineno < 1 or lineno > len(lines):
            checked["verdict"] = "rejected"
            checked["verdict_reason"] = (
                "Baris %s tidak ada di file %s (file hanya punya %d baris)."
                % (lineno, rel_file, len(lines))
            )
            results.append(checked)
            continue

        claimed_line = lines[lineno - 1].rstrip("\n")
        claimed_code = (finding.get("code") or "").strip()
        if claimed_code and claimed_code != claimed_line.strip():
            checked["verdict"] = "rejected"
            checked["verdict_reason"] = (
                "Baris sumber yang dibaca ulang tidak cocok dengan code "
                "yang diklaim finding ini."
            )
            results.append(checked)
            continue

        if claimed_line.strip().startswith("#"):
            checked["verdict"] = "rejected"
            checked["verdict_reason"] = (
                "Baris yang diklaim ternyata komentar, bukan kode."
            )
            results.append(checked)
            continue

        if _is_test_file(rel_file):
            checked["verdict"] = "rejected"
            checked["verdict_reason"] = (
                "Kode berada di file fixture test, bukan kode produk."
            )
            results.append(checked)
            continue

        try:
            tree = ast.parse(text, filename=rel_file)
            call_names = _call_names_at_line(tree, lineno)
        except SyntaxError:
            call_names = []

        checker = _CHECKERS.get(rule)
        if checker is None:
            checked["verdict"] = "needs_validation"
            checked["verdict_reason"] = (
                "Rule %s tidak dikenal verifier, jadi klaim ini tidak "
                "dapat diputuskan." % rule
            )
            results.append(checked)
            continue

        verdict, reason = checker(claimed_line, call_names)
        checked["verdict"] = verdict
        checked["verdict_reason"] = reason
        results.append(checked)

    return results
