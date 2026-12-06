"""Shared fixtures of the logfilter tests: synthetic entries, a fake journalctl and the end-to-end base class."""

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logfilter.py")

BASE_TS = 1760000000000000  # microseconds

FAKE_JOURNALCTL = """#!{python}
import json
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
with open(os.path.join(here, "args.log"), "a", encoding="utf-8") as f:
    f.write(json.dumps(args) + "\\n")

host = "palvelin"
after = None
for a in args:
    if a.startswith("_HOSTNAME="):
        host = a.split("=", 1)[1]
    elif a.startswith("--after-cursor="):
        after = a.split("=", 1)[1]

path = os.path.join(here, f"entries-{{host}}.json")
entries = []
if os.path.exists(path):
    with open(path, encoding="utf-8") as f:
        entries = json.load(f)

if after is not None:
    for i, e in enumerate(entries):
        if isinstance(e, dict) and e.get("__CURSOR") == after:
            entries = entries[i + 1:]
            break

for e in entries:
    print(e if isinstance(e, str) else json.dumps(e))
sys.stdout.flush()

if host == os.environ.get("FAKE_FAIL_HOST"):
    sys.exit(3)
"""


def entry(n, msg, prio=4, **fields):
    """Synthetic journal entry number n.

    ident (default "app") and unit (default "app.service", None for none) set SYSLOG_IDENTIFIER and
    _SYSTEMD_UNIT; prio None leaves PRIORITY out. Other keyword arguments are added as fields.
    """
    unit = fields.pop("unit", "app.service")
    e = {
        "__CURSOR": f"s=synthetic;i={n:x}",
        "__REALTIME_TIMESTAMP": str(BASE_TS + n * 1_000_000),
        "MESSAGE": msg,
        "SYSLOG_IDENTIFIER": fields.pop("ident", "app"),
        "_TRANSPORT": "syslog",
        "_HOSTNAME": "palvelin",
    }
    if prio is not None:
        e["PRIORITY"] = str(prio)
    if unit is not None:
        e["_SYSTEMD_UNIT"] = unit
    e.update(fields)
    return e


def kernel(n, msg, prio=4, **extra):
    return entry(n, msg, prio=prio, ident="kernel", unit=None, _TRANSPORT="kernel", **extra)


def journalctl_calls(bin_dir):
    """Argument lists of the fake journalctl calls logged in bin_dir."""
    path = os.path.join(bin_dir, "args.log")
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


class E2EBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        root = self._tmp.name
        self.bin = os.path.join(root, "bin")
        self.state = os.path.join(root, "state")
        self.reports = os.path.join(root, "reports")
        os.mkdir(self.bin)
        fake = os.path.join(self.bin, "journalctl")
        with open(fake, "w", encoding="utf-8") as f:
            f.write(FAKE_JOURNALCTL.format(python=sys.executable))
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        self.env = dict(
            os.environ, PATH=self.bin + os.pathsep + os.environ.get("PATH", ""), PYTHONDONTWRITEBYTECODE="1"
        )
        self.env.pop("FAKE_FAIL_HOST", None)

    def set_entries(self, entries, host="palvelin"):
        with open(os.path.join(self.bin, f"entries-{host}.json"), "w", encoding="utf-8") as f:
            json.dump(entries, f)

    def run_lf(self, *args, state=True, fail_host=None):
        cmd = [sys.executable, SCRIPT, *args]
        if state:
            cmd.append(f"--state-dir={self.state}")
        env = dict(self.env)
        if fail_host:
            env["FAKE_FAIL_HOST"] = fail_host
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30, check=False)

    def state_path(self, name, host="palvelin"):
        return os.path.join(self.state, host, name)

    def read_state(self, name, host="palvelin"):
        with open(self.state_path(name, host), encoding="utf-8") as f:
            return f.read()

    def pattern_lines(self, out):
        return [line for line in out.splitlines() if line and not line.startswith(" ") and re.search(r" x\d+  ", line)]

    def pattern_line(self, out, text):
        """The pattern header line whose following 'pattern:' line contains text."""
        lines = out.splitlines()
        for i, line in enumerate(lines):
            if line.startswith("  pattern: ") and text in line:
                return lines[i - 1]
        self.fail(f"no pattern containing {text!r} in:\n{out}")

    def assertOk(self, res):
        self.assertEqual(res.returncode, 0, res.stderr)
