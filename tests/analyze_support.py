"""Shared fixtures of the analyze tests: synthetic reports and replies, a fake Ollama server and MainBase."""

import contextlib
import http.server
import io
import json
import os
import re
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analyze

# --- Synthetic data ----------------------------------------------------------

HEADER_LINES = [
    "=== {host} ===",
    "mode: since cursor",
    "range: 2026-10-01T00:00:01+03:00 -> 2026-10-01T23:59:58+03:00",
    "entries read: 120  (err=4 warning=6 info=110)",
    "dropped as noise: 7",
    "selected: {selected} entries in {n} patterns (0 with rule matches, 0 new)",
]


def make_block(i, ips=False):
    lines = [
        f"err demo{i}.service x{i + 1}  2026-10-01T01:00:00+03:00 -> 2026-10-01T02:00:00+03:00",
        f"  pattern: demo{i} failed to read block <N> on sd<N>",
        f"  example: demo{i} failed to read block 1234 on sda1",
    ]
    if ips:
        lines.append("  top IPs: 192.0.2.10 x3, 2001:db8::5 x1 (2 distinct)")
    return "\n".join(lines)


def make_report(host, n_patterns, note=False, pad=0):
    header = [s.format(host=host, selected=n_patterns * 2, n=n_patterns) for s in HEADER_LINES]
    if note:
        header.append("note: no saved patterns for this host yet, so every pattern is marked new")
    blocks = []
    for i in range(n_patterns):
        b = make_block(i, ips=(i % 2 == 0))
        if pad:
            b += "\n  example: " + "x" * pad
        blocks.append(b)
    report = "\n".join(header + [""] + blocks)
    return f"{report}\nreport size: {len(report)} characters\n", "\n".join(header), blocks


def result(summary="Host looks fine.", issues=None):
    return {"summary": summary, "issues": issues or []}


def issue(severity="high", known=False, title="demo failed", details="It failed twice."):
    return {"severity": severity, "known": known, "title": title, "details": details}


DATA = re.compile(r"<data-([0-9a-f]{16})>\n(.*)\n</data-\1>", re.DOTALL)


def llm(url, model="m", system="s"):
    return {"url": url, "model": model, "system": system}


def unwrap(content):
    """Return the text between the <data-ID> markers of a user message."""
    m = DATA.fullmatch(content)
    if not m:
        raise AssertionError(f"user message is not inside data markers: {content[:200]!r}")
    return m[2]


# --- Fake Ollama server ------------------------------------------------------


def ok(res=None, prompt=100, ev=50, done_reason="stop"):
    content = json.dumps(res if res is not None else result())
    return 200, {
        "model": "fake",
        "message": {"role": "assistant", "content": content},
        "done": True,
        "done_reason": done_reason,
        "prompt_eval_count": prompt,
        "eval_count": ev,
    }


def raw(content, **kw):
    status, body = ok(**kw)
    body["message"]["content"] = content
    return status, body


def schema_invalid():
    return ok({"summary": 5, "issues": "none"})


def non_json():
    return raw("this is not json")


def length():
    return ok(done_reason="length")


def context_full():
    return ok(prompt=analyze.NUM_CTX - 10, ev=10)


def http_error(status=404):
    return status, {"error": "model 'missing' not found"}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(n)
        try:
            body = json.loads(data)
        except ValueError:
            body = None
        srv = self.server
        # raw request target: http.server collapses a leading "//" in self.path
        path = self.requestline.split()[1]
        with srv.lock:
            srv.requests.append((path, body))
            status, payload = srv.replies.pop(0) if len(srv.replies) > 1 else srv.replies[0]
        out = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


class FakeServerMixin:
    """Fake Ollama server for each test, and a short REQUEST_TIMEOUT for every request a test makes.

    A subclass that defines setUp must call super().setUp().
    """

    def setUp(self):
        super().setUp()
        # no 900 s hang if a server stalls, including another process that took a closed_port_url() port
        timeout = mock.patch.object(analyze, "REQUEST_TIMEOUT", 10)
        timeout.start()
        self.addCleanup(timeout.stop)

    def start_server(self, *replies):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        srv.daemon_threads = True
        srv.lock = threading.Lock()
        srv.requests = []
        srv.replies = list(replies) or [ok()]
        thread = threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.server = srv
        self.url = f"http://127.0.0.1:{srv.server_address[1]}"
        return srv

    def set_replies(self, *replies):
        with self.server.lock:
            self.server.replies = list(replies)

    @property
    def requests(self):
        return self.server.requests


def no_message():
    return 200, {"model": "fake", "done": True, "done_reason": "stop"}


def closed_port_url():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"


class MainBase(FakeServerMixin, unittest.TestCase):
    """Runs main() on a temporary report directory, with no retry waits and no giving up."""

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.report_dir = os.path.join(self.tmp, "reports")
        os.mkdir(self.report_dir)
        self.known = os.path.join(self.tmp, "known-issues.txt")
        for name, value in (("RETRY_DELAYS", [0, 0]), ("GIVE_UP_DAYS", 36500)):  # synthetic stamps are old
            p = mock.patch.object(analyze, name, value)
            p.start()
            self.addCleanup(p.stop)

    def add_report(self, host, stamp, n_patterns=2, **kw):
        d = os.path.join(self.report_dir, host)
        os.makedirs(d, exist_ok=True)
        text, header, blocks = make_report(host, n_patterns, **kw)
        with open(os.path.join(d, f"{stamp}.txt"), "w", encoding="utf-8") as f:
            f.write(text)
        return header, blocks

    def analysis_path(self, host, stamp):
        return os.path.join(self.report_dir, host, f"{stamp}.analysis.txt")

    def read_analysis(self, host, stamp):
        with open(self.analysis_path(host, stamp), encoding="utf-8") as f:
            return f.read()

    def run_main(self, *args, url=None):
        argv = [
            "analyze.py",
            "--report-dir",
            self.report_dir,
            "--url",
            url or self.url,
            "--known-issues",
            self.known,
            *args,
        ]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = analyze.main()
        return rc, out.getvalue(), err.getvalue()

    def all_files(self):
        found = []
        for root, _, files in os.walk(self.report_dir):
            found.extend(os.path.relpath(os.path.join(root, f), self.report_dir) for f in files)
        return sorted(found)
