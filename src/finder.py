"""Static analysis finder for the Agentware 2026 T6 Open agent.

Stdlib only. Parses Python source files with ``ast`` and never imports
the analysed code. Every rule is a pure syntactic check over the AST
plus the exact source line, so comments and string literals are never
flagged as code.
"""

import ast
import os
import re

# Directories never descended into while walking a target tree.
SKIP_DIRS = {".git", "__pycache__", "venv", ".venv"}

# SQL keywords that mark a string as a query under construction.
_SQL_KEYWORDS = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
# Variable names that suggest a stored credential.
_SENSITIVE_NAME = re.compile(r"key|token|secret|password|api_key", re.IGNORECASE)
# A value that looks like a real credential: letters plus digits/symbols.
_HAS_LETTER = re.compile(r"[A-Za-z]")
_HAS_DIGIT_OR_SYMBOL = re.compile(r"[0-9]|[^\w\s]")

RULES = {
    "PY-EVAL": {
        "title": "Dynamic code execution with eval()/exec()",
        "severity": "High",
        "description": (
            "eval() or exec() is called with an argument that is not a "
            "literal, so attacker-controlled text can become code."
        ),
        "impact": (
            "Arbitrary code execution in the process that runs the call, "
            "with the full privileges of that process."
        ),
        "remediation": (
            "Do not evaluate untrusted text. Parse it with a safe parser "
            "(ast.literal_eval for literals, json for data) or restructure "
            "the code so no dynamic evaluation is needed."
        ),
    },
    "PY-PICKLE": {
        "title": "Unsafe pickle deserialization",
        "severity": "High",
        "description": (
            "pickle.loads() or pickle.load() is called on data that is not "
            "a literal, so untrusted bytes can be deserialized."
        ),
        "impact": (
            "Unpickling untrusted data is arbitrary code execution: a "
            "crafted pickle can run code during deserialization."
        ),
        "remediation": (
            "Never unpickle untrusted data. Use a safe format such as JSON "
            "and validate the decoded value against an explicit schema."
        ),
    },
    "PY-SHELL": {
        "title": "Shell command execution with untrusted input",
        "severity": "High",
        "description": (
            "A shell is invoked (shell=True, os.system() or os.popen()) or "
            "a command string is built from a variable or f-string."
        ),
        "impact": (
            "Shell command injection: a value containing shell "
            "metacharacters can run arbitrary commands."
        ),
        "remediation": (
            "Pass the command as a list of arguments with shell=False, "
            "never interpolate values into a command string, and validate "
            "any value that must reach the command line."
        ),
    },
    "PY-SQL": {
        "title": "SQL query built by string interpolation",
        "severity": "Medium",
        "description": (
            "A SQL query is built with an f-string, the % operator or "
            ".format() interpolating a variable instead of using a "
            "parameter placeholder."
        ),
        "impact": (
            "SQL injection: an interpolated value can change the query "
            "structure and read, modify or delete data."
        ),
        "remediation": (
            "Use parameterised queries: put ? or %s placeholders in the "
            "SQL text and pass the values separately to execute()."
        ),
    },
    "PY-HARDCODED-SECRET": {
        "title": "Hardcoded secret in source",
        "severity": "Medium",
        "description": (
            "A long string literal that mixes letters with digits or "
            "symbols is assigned to a variable whose name suggests a "
            "credential (key, token, secret, password, api_key)."
        ),
        "impact": (
            "Anyone who can read the source (including a leaked or public "
            "repository) learns the credential and can impersonate the "
            "service that trusts it."
        ),
        "remediation": (
            "Read the value from the environment (os.environ) or a secret "
            "manager at runtime, rotate the exposed value, and never "
            "commit secrets to source control."
        ),
    },
    "PY-WEAK-HASH": {
        "title": "Weak hash function md5()/sha1()",
        "severity": "Low",
        "description": (
            "hashlib.md5() or hashlib.sha1() is used. Both are broken for "
            "collision resistance and are too fast for password hashing."
        ),
        "impact": (
            "Collisions can be forged cheaply, and digests offer little "
            "protection if the hashed value is sensitive."
        ),
        "remediation": (
            "Use hashlib.sha256() or hashlib.sha512() for integrity, and a "
            "purpose-built password hash (bcrypt, argon2, scrypt) for "
            "passwords."
        ),
    },
    "PY-WEAK-RANDOM": {
        "title": "Weak randomness used for a credential value",
        "severity": "Low",
        "description": (
            "random.random(), random.choice() or random.randint() is used "
            "to build a value whose name suggests a token, secret, key or "
            "password."
        ),
        "impact": (
            "The random module is predictable: an attacker who observes "
            "outputs can guess future tokens or secrets."
        ),
        "remediation": (
            "Use the secrets module (secrets.token_hex, "
            "secrets.choice, secrets.randbelow) for anything "
            "security-sensitive."
        ),
    },
    "PY-HTTP": {
        "title": "Insecure HTTP or disabled TLS verification",
        "severity": "Low",
        "description": (
            "A request is made with verify=False, or an endpoint URL uses "
            "plain http:// instead of https://."
        ),
        "impact": (
            "Traffic can be read or modified in transit, and a disabled "
            "certificate check lets an attacker impersonate the server."
        ),
        "remediation": (
            "Use https:// endpoints and leave certificate verification "
            "enabled (verify=True, the default)."
        ),
    },
}

# Calls that always run through a shell.
_SHELL_ALWAYS = {"os.system", "os.popen"}
# subprocess entry points that accept a command plus shell=.
_SUBPROCESS_CALLS = {
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_output",
    "subprocess.check_call",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
}
_REQUESTS_CALLS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.delete",
    "requests.head",
    "requests.patch",
    "requests.request",
    "requests.options",
}
_WEAK_HASH_CALLS = {"hashlib.md5", "hashlib.sha1"}
_WEAK_RANDOM_CALLS = {
    "random.random",
    "random.choice",
    "random.randint",
    "random.randrange",
}


def _is_literal(node):
    """True for a plain literal (string, bytes, number, bool, None)."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(
        node.op, (ast.USub, ast.UAdd, ast.Not)
    ):
        return _is_literal(node.operand)
    return False


def _collect_imports(tree):
    """Map local names to fully qualified names (``sp`` -> ``subprocess``)."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                local = item.asname or item.name.split(".")[0]
                aliases[local] = item.name
        elif isinstance(node, ast.ImportFrom):
            if not node.module:
                continue
            for item in node.names:
                local = item.asname or item.name
                aliases[local] = node.module + "." + item.name
    return aliases


def _dotted_name(node, aliases):
    """Resolve a call target to a dotted name, or None if unresolvable."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value, aliases)
        if base is None:
            return None
        return base + "." + node.attr
    return None


def _docstring_nodes(tree):
    """AST nodes that are module/class/function docstrings (not code)."""
    found = set()
    stack = [tree]
    while stack:
        node = stack.pop()
        body = getattr(node, "body", None)
        if isinstance(body, list) and body:
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                found.add(id(first.value))
        for child in ast.iter_child_nodes(node):
            stack.append(child)
    return found


class _Visitor(ast.NodeVisitor):
    def __init__(self, rel_file, lines, aliases, docstrings):
        self.rel_file = rel_file
        self.lines = lines
        self.aliases = aliases
        self.docstrings = docstrings
        self.findings = []
        self._seen = set()
        self._http_lines = set()

    # -- helpers ---------------------------------------------------------
    def _code(self, lineno):
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].rstrip("\n")
        return ""

    def _add(self, rule, node, confidence):
        key = (rule, node.lineno)
        if key in self._seen:
            return
        self._seen.add(key)
        meta = RULES[rule]
        self.findings.append(
            {
                "title": meta["title"],
                "severity": meta["severity"],
                "confidence": confidence,
                "file": self.rel_file,
                "line": node.lineno,
                "end_line": node.end_lineno or node.lineno,
                "code": self._code(node.lineno),
                "rule": rule,
                "description": meta["description"],
                "impact": meta["impact"],
                "remediation": meta["remediation"],
                "finder": "finder",
            }
        )

    def _joined_str_sql(self, node):
        """True if a JoinedStr (f-string) builds a SQL query."""
        has_value = any(
            isinstance(part, ast.FormattedValue) for part in node.values
        )
        if not has_value:
            return False
        literal = "".join(
            part.value for part in node.values if isinstance(part, ast.Constant)
        )
        return bool(_SQL_KEYWORDS.search(literal))

    # -- calls -----------------------------------------------------------
    def visit_Call(self, node):
        name = _dotted_name(node.func, self.aliases)

        if name in ("eval", "exec"):
            if node.args and not _is_literal(node.args[0]):
                self._add("PY-EVAL", node, "high")

        elif name in ("pickle.loads", "pickle.load"):
            if node.args and not _is_literal(node.args[0]):
                self._add("PY-PICKLE", node, "high")

        elif name in _SHELL_ALWAYS:
            self._add("PY-SHELL", node, "high")

        elif name in _SUBPROCESS_CALLS:
            shell_kw = None
            for kw in node.keywords:
                if kw.arg == "shell":
                    shell_kw = kw.value
            shell_true = isinstance(shell_kw, ast.Constant) and shell_kw.value is True
            first = node.args[0] if node.args else None
            if first is None:
                for kw in node.keywords:
                    if kw.arg in ("args", "cmd"):
                        first = kw.value
            if shell_true:
                self._add("PY-SHELL", node, "high")
            elif isinstance(first, ast.JoinedStr):
                self._add("PY-SHELL", node, "high")
            elif isinstance(
                first, (ast.Name, ast.BinOp, ast.Call, ast.Subscript, ast.Attribute)
            ):
                # A variable-derived command string (not a list literal).
                self._add("PY-SHELL", node, "medium")
            # List/Tuple first argument and plain literal strings are safe.

        elif name in _WEAK_HASH_CALLS:
            self._add("PY-WEAK-HASH", node, "high")

        elif name in _REQUESTS_CALLS:
            bad_verify = any(
                kw.arg == "verify"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is False
                for kw in node.keywords
            )
            plain_http = False
            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if "http://" in arg.value:
                        plain_http = True
                elif isinstance(arg, ast.JoinedStr):
                    literal = "".join(
                        part.value
                        for part in arg.values
                        if isinstance(part, ast.Constant)
                    )
                    if "http://" in literal:
                        plain_http = True
            if bad_verify or plain_http:
                self._http_lines.add(node.lineno)
                self._add("PY-HTTP", node, "high")

        elif isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            # "SELECT ... {}".format(value) -- value is the format string.
            target = node.func.value
            if (
                isinstance(target, ast.Constant)
                and isinstance(target.value, str)
                and _SQL_KEYWORDS.search(target.value)
                and (node.args or node.keywords)
                and "?" not in target.value
                and "%s" not in target.value
            ):
                self._add("PY-SQL", node, "medium")

        self.generic_visit(node)

    # -- SQL string construction -----------------------------------------
    def visit_JoinedStr(self, node):
        if self._joined_str_sql(node):
            self._add("PY-SQL", node, "high")
        else:
            literal = "".join(
                part.value
                for part in node.values
                if isinstance(part, ast.Constant)
            )
            if "http://" in literal and node.lineno not in self._http_lines:
                self._http_lines.add(node.lineno)
                self._add("PY-HTTP", node, "medium")
        self.generic_visit(node)

    def visit_BinOp(self, node):
        if (
            isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
            and _SQL_KEYWORDS.search(node.left.value)
            and "?" not in node.left.value
            and "%s" not in node.left.value
        ):
            self._add("PY-SQL", node, "medium")
        self.generic_visit(node)

    # -- assignments ------------------------------------------------------
    def _check_weak_random(self, targets, value):
        sensitive = any(
            isinstance(t, ast.Name) and _SENSITIVE_NAME.search(t.id)
            for t in targets
        )
        if not sensitive or value is None:
            return
        for sub in ast.walk(value):
            if isinstance(sub, ast.Call):
                name = _dotted_name(sub.func, self.aliases)
                if name in _WEAK_RANDOM_CALLS:
                    self._add("PY-WEAK-RANDOM", sub, "medium")
                    return

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name) and _SENSITIVE_NAME.search(target.id):
                value = node.value
                if (
                    isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                    and len(value.value) >= 16
                    and _HAS_LETTER.search(value.value)
                    and _HAS_DIGIT_OR_SYMBOL.search(value.value)
                ):
                    self._add("PY-HARDCODED-SECRET", node, "high")
        self._check_weak_random(node.targets, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if isinstance(node.target, ast.Name) and _SENSITIVE_NAME.search(
            node.target.id
        ):
            value = node.value
            if (
                isinstance(value, ast.Constant)
                and isinstance(value.value, str)
                and len(value.value) >= 16
                and _HAS_LETTER.search(value.value)
                and _HAS_DIGIT_OR_SYMBOL.search(value.value)
            ):
                self._add("PY-HARDCODED-SECRET", node, "high")
        self._check_weak_random([node.target], node.value)
        self.generic_visit(node)

    # -- plain http:// string literals ------------------------------------
    def visit_Constant(self, node):
        if (
            isinstance(node.value, str)
            and "http://" in node.value
            and id(node) not in self.docstrings
            and node.lineno not in self._http_lines
        ):
            self._http_lines.add(node.lineno)
            self._add("PY-HTTP", node, "medium")
        # No generic_visit needed: constants have no children.


def _iter_py_files(target_root):
    for dirpath, dirnames, filenames in os.walk(target_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if name.endswith(".py"):
                yield os.path.join(dirpath, name)


def find(target_root: str) -> list[dict]:
    """Return all findings under ``target_root``, sorted by file, line."""
    findings = []
    for path in _iter_py_files(target_root):
        rel_file = os.path.relpath(path, target_root)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                source = handle.read()
        except OSError:
            continue
        lines = source.splitlines(keepends=True)
        try:
            tree = ast.parse(source, filename=rel_file)
        except SyntaxError:
            continue
        aliases = _collect_imports(tree)
        visitor = _Visitor(rel_file, lines, aliases, _docstring_nodes(tree))
        visitor.visit(tree)
        findings.extend(visitor.findings)
    findings.sort(key=lambda item: (item["file"], item["line"], item["rule"]))
    for index, item in enumerate(findings, start=1):
        item["id"] = "F-%03d" % index
    # Keep the exact key set in a stable order.
    ordered = []
    for item in findings:
        ordered.append(
            {
                "id": item["id"],
                "title": item["title"],
                "severity": item["severity"],
                "confidence": item["confidence"],
                "file": item["file"],
                "line": item["line"],
                "end_line": item["end_line"],
                "code": item["code"],
                "rule": item["rule"],
                "description": item["description"],
                "impact": item["impact"],
                "remediation": item["remediation"],
                "finder": item["finder"],
            }
        )
    return ordered
