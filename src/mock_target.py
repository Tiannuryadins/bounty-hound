"""Mock vulnerable target for the Agentware 2026 T6 Open agent.

Builds a small, fully deterministic fake Python package with exactly
one planted vulnerability per finder rule (8 in total) plus benign
counterparts that must never be flagged. Every planted secret is
obviously fake (``sk-fake-...-TEST-ONLY-...``) and no value here
resembles a real credential. Nothing in the generated package is
ever executed by this module; it only writes text files.
"""

import os
import shutil

FAKE_SECRET = "sk-fake-0000-TEST-ONLY-12345678"

_APP_PY = '''"""Shop demo application (mock target, fake data only)."""
import subprocess

import requests


def run_user_code(code):
    return eval(code)


def list_files():
    return subprocess.run(["ls", "-la"], shell=False, capture_output=True, text=True)


def run_command(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def fetch_status():
    return requests.get("http://api.example.test/status", verify=False, timeout=5)


def fetch_secure():
    return requests.get("https://api.example.test/status", timeout=5)
'''

_DB_PY = '''"""Fake database helpers (mock target)."""
import sqlite3


def get_user_by_name(conn, username):
    query = f"SELECT * FROM users WHERE name = '{username}'"
    return conn.execute(query).fetchall()


def get_user_by_id(conn, user_id):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall()


def get_user_by_email(conn, email):
    return conn.execute("SELECT * FROM users WHERE email = %s", (email,)).fetchall()
'''

_AUTH_PY = '''"""Fake authentication helpers (mock target)."""
import hashlib
import random
import secrets

API_KEY = "sk-fake-0000-TEST-ONLY-12345678"


def make_token():
    return hashlib.md5(b"fake-user").hexdigest()


def make_secure_hash(data):
    return hashlib.sha256(data).hexdigest()


def make_password_token():
    token = random.choice("abcdefghij1234567890")
    return token


def make_secret():
    return secrets.token_hex(16)
'''

_UTILS_PY = '''"""Fake utility helpers (mock target)."""
import os
import pickle
import subprocess

SECRET_FROM_ENV = os.environ.get("SHOP_API_KEY")


def load_session(data):
    return pickle.loads(data)


def load_safe(data):
    return data.decode("utf-8")


def run_ls():
    return subprocess.run(["ls"], shell=False, capture_output=True, text=True)
'''

_INIT_PY = '''"""Mock shop package (fake data only)."""
'''

_TEST_SAFE_PY = '''"""Benign tests for the mock target (no planted findings)."""
import hashlib
import os
import secrets
import subprocess


def test_safe_hash():
    assert hashlib.sha256(b"fake").hexdigest()


def test_safe_random():
    assert secrets.token_hex(8)


def test_safe_subprocess():
    result = subprocess.run(["echo", "ok"], shell=False, capture_output=True, text=True)
    assert result.returncode == 0


def test_secret_from_env():
    assert os.environ.get("SHOP_API_KEY", "") == ""
'''

# rule -> (relative file, unique marker substring, title)
_PLANTED = [
    (
        "PY-EVAL",
        "shop/app.py",
        "return eval(code)",
        "Dynamic code execution with eval()/exec()",
    ),
    (
        "PY-PICKLE",
        "shop/utils.py",
        "return pickle.loads(data)",
        "Unsafe pickle deserialization",
    ),
    (
        "PY-SHELL",
        "shop/app.py",
        "return subprocess.run(cmd, shell=True",
        "Shell command execution with untrusted input",
    ),
    (
        "PY-SQL",
        "shop/db.py",
        "query = f\"SELECT * FROM users WHERE name",
        "SQL query built by string interpolation",
    ),
    (
        "PY-HARDCODED-SECRET",
        "shop/auth.py",
        'API_KEY = "sk-fake-0000-TEST-ONLY-12345678"',
        "Hardcoded secret in source",
    ),
    (
        "PY-WEAK-HASH",
        "shop/auth.py",
        "return hashlib.md5(b\"fake-user\")",
        "Weak hash function md5()/sha1()",
    ),
    (
        "PY-WEAK-RANDOM",
        "shop/auth.py",
        'token = random.choice("abcdefghij1234567890")',
        "Weak randomness used for a credential value",
    ),
    (
        "PY-HTTP",
        "shop/app.py",
        'requests.get("http://api.example.test/status"',
        "Insecure HTTP or disabled TLS verification",
    ),
]

_FILES = {
    "shop/app.py": _APP_PY,
    "shop/db.py": _DB_PY,
    "shop/auth.py": _AUTH_PY,
    "shop/utils.py": _UTILS_PY,
    "shop/__init__.py": _INIT_PY,
    "tests/test_safe.py": _TEST_SAFE_PY,
}


def _find_line(dest, rel_file, marker):
    path = os.path.join(dest, rel_file)
    with open(path, "r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if marker in line:
                return number
    raise ValueError("marker not found in %s: %r" % (rel_file, marker))


def build_mock_target(dest: str) -> dict:
    """Create the mock target package under ``dest`` and report planted vulns."""
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    for rel_file, content in _FILES.items():
        path = os.path.join(dest, rel_file)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    planted = []
    for rule, rel_file, marker, title in _PLANTED:
        planted.append(
            {
                "rule": rule,
                "file": rel_file,
                "line": _find_line(dest, rel_file, marker),
                "title": title,
            }
        )
    planted.sort(key=lambda item: (item["file"], item["line"], item["rule"]))
    return {"root": dest, "planted": planted}


def clean_mock_target(dest):
    """Remove the mock target directory created by build_mock_target."""
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    elif os.path.lexists(dest):
        os.remove(dest)
