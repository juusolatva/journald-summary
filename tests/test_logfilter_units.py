"""Normalization, journal entry helpers, state files and journal reading."""

import os
import re
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from collections import Counter
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logfilter_support import BASE_TS, SCRIPT

import logfilter


class NormalizeTest(unittest.TestCase):
    def norm(self, msg):
        return logfilter.normalize(msg)

    def test_ipv4(self):
        self.assertEqual(self.norm("connect from 192.0.2.10 port 22"), ("connect from <IP> port <N>", ["192.0.2.10"]))
        self.assertEqual(self.norm("to 203.0.113.5:443"), ("to <IP>:<N>", ["203.0.113.5"]))

    def test_ipv6(self):
        self.assertEqual(self.norm("peer 2001:db8::1 up"), ("peer <IP> up", ["2001:db8::1"]))
        self.assertEqual(self.norm("peer [2001:db8:1::25]:443"), ("peer [<IP>]:<N>", ["2001:db8:1::25"]))
        self.assertEqual(self.norm("x 2001:db8:0:0:1:2:3:4 y"), ("x <IP> y", ["2001:db8:0:0:1:2:3:4"]))
        self.assertEqual(self.norm("listening on ::"), ("listening on <IP>", ["::"]))

    def test_ipv6_followed_by_colon(self):
        self.assertEqual(self.norm("host 2001:db8::1: timeout"), ("host <IP>: timeout", ["2001:db8::1"]))
        self.assertEqual(self.norm("peer ::1: refused"), ("peer <IP>: refused", ["::1"]))
        self.assertEqual(self.norm("to 2001:db8:abcd::5:"), ("to <IP>:", ["2001:db8:abcd::5"]))
        full = "2001:db8:1:2:3:4:5:6"  # seven colons, eight with the delimiter
        self.assertEqual(self.norm(f"host {full}: timeout"), ("host <IP>: timeout", [full]))
        self.assertEqual(self.norm("host 2001:db8::: timeout"), ("host <IP>: timeout", ["2001:db8::"]))
        self.assertEqual(self.norm("listening on 2001:db8::"), ("listening on <IP>", ["2001:db8::"]))
        self.assertEqual(
            self.norm("nine 1:2:3:4:5:6:7:8:9 groups"), ("nine <N>:<N>:<N>:<N>:<N>:<N>:<N>:<N>:<N> groups", [])
        )
        # not addresses without the colon either
        self.assertEqual(self.norm("lease aa:bb:cc:dd:ee:ff: x"), ("lease <MAC>: x", []))
        self.assertEqual(self.norm("at 10:20:30: x"), ("at <TIME>: x", []))
        self.assertEqual(self.norm("value dead:beef:cafe: x"), ("value dead:beef:cafe: x", []))

    def test_ip_list_with_duplicates(self):
        _, ips = self.norm("a 192.0.2.1 b 2001:db8::5 c 192.0.2.1 d 198.51.100.2")
        self.assertEqual(sorted(ips), sorted(["192.0.2.1", "192.0.2.1", "198.51.100.2", "2001:db8::5"]))

    def test_invalid_ip_like_strings_not_ip(self):
        tpl, ips = self.norm("version 300.1.2.3")
        self.assertEqual(ips, [])
        self.assertNotIn("<IP>", tpl)
        tpl, ips = self.norm("value dead:beef:cafe here")
        self.assertEqual((tpl, ips), ("value dead:beef:cafe here", []))
        tpl, ips = self.norm("std::vector failed")
        self.assertEqual((tpl, ips), ("std::vector failed", []))

    def test_mac_before_time(self):
        self.assertEqual(self.norm("lease aa:bb:cc:11:22:33 renewed"), ("lease <MAC> renewed", []))
        self.assertEqual(self.norm("lease 00:11:22:33:44:55"), ("lease <MAC>", []))

    def test_uuid(self):
        self.assertEqual(self.norm("mount 123e4567-e89b-12d3-a456-426614174000 ok"), ("mount <UUID> ok", []))
        self.assertEqual(self.norm("id 12345678-1234-1234-1234-123456789ABC"), ("id <UUID>", []))

    def test_hex(self):
        self.assertEqual(self.norm("at 0x1F and 0xdeadbeef"), ("at <HEX> and <HEX>", []))
        self.assertEqual(self.norm("hash a1b2c3d4e5"), ("hash <HEX>", []))
        # bare hex needs at least one digit and one letter and length >= 8
        self.assertEqual(self.norm("word deadbeef"), ("word deadbeef", []))
        self.assertEqual(self.norm("short a1b2c3"), ("short a1b2c3", []))
        self.assertEqual(self.norm("num 12345678"), ("num <N>", []))

    def test_numbers(self):
        self.assertEqual(self.norm("took 1500ms, 3.5GHz, 512MB, 42"), ("took <N>, <N>, <N>, <N>", []))
        self.assertEqual(self.norm("on sda1 eth0"), ("on sda1 eth0", []))
        self.assertEqual(self.norm("version 1.2.3"), ("version <N>", []))

    def test_timestamps(self):
        self.assertEqual(self.norm("at 2026-10-21T10:20:30.123+03:00 x"), ("at <TIME> x", []))
        self.assertEqual(self.norm("at 2026-10-21 10:20:30Z x"), ("at <TIME> x", []))
        self.assertEqual(self.norm("at 10:20:30 x"), ("at <TIME> x", []))
        self.assertEqual(self.norm("at 9:05:01.5 x"), ("at <TIME> x", []))

    def test_ipv6_with_decimal_groups_not_eaten_by_time(self):
        self.assertEqual(self.norm("from 2001:db8::12:34:56 port 22"), ("from <IP> port <N>", ["2001:db8::12:34:56"]))

    def test_ipv6_with_two_char_groups_not_eaten_by_mac(self):
        self.assertEqual(
            self.norm("peer 2001:db8:aa:bb:cc:dd:ee:ff up"), ("peer <IP> up", ["2001:db8:aa:bb:cc:dd:ee:ff"])
        )


class ExtraNormalizersTest(unittest.TestCase):
    def test_invalid_user(self):
        self.assertEqual(
            logfilter.normalize("Invalid user someone from 192.0.2.7 port 2222"),
            ("Invalid user <USER> from <IP> port <N>", ["192.0.2.7"]),
        )

    def test_veth(self):
        self.assertEqual(
            logfilter.normalize("veth1a2b3c4: entered promiscuous mode")[0], "veth<ID>: entered promiscuous mode"
        )

    def test_dumped_core_truncated(self):
        msg = "Process 4321 (worker) of user 1000 dumped core.\n\nStack trace of thread 4321:\n#0 0x00007f in foo"
        self.assertEqual(logfilter.normalize(msg)[0], "Process <N> (worker) of user <N> dumped core.")

    def test_libata_regs(self):
        msg = "ata1.00: cmd 60/08:00:00:00:00/00:00:00:00:00/40 tag 0 ncq dma 4096 in"
        self.assertEqual(logfilter.normalize(msg)[0], "ata1.<N>: cmd <REGS> tag <N> ncq dma <N> in")
        msg = "ata1.00: status: { DRDY ERR } res 41/40:00:00:00:00/00:00:00:00:00/00 Emask 0x9"
        self.assertEqual(logfilter.normalize(msg)[0], "ata1.<N>: status: { DRDY ERR } res <REGS> Emask <HEX>")


class HelpersTest(unittest.TestCase):
    def test_text(self):
        self.assertIsNone(logfilter.text(None))
        self.assertEqual(logfilter.text("plain"), "plain")
        self.assertEqual(logfilter.text(list(b"hi there")), "hi there")
        self.assertEqual(logfilter.text([0xFF, 0x41]), "�A")
        self.assertEqual(logfilter.text(["first", "second"]), "first")
        self.assertIsNone(logfilter.text([]))
        self.assertEqual(logfilter.text(5), "5")

    def test_source_of(self):
        so = logfilter.source_of
        self.assertEqual(so({"_TRANSPORT": "kernel", "_SYSTEMD_UNIT": "x.service"}, "kernel"), "kernel")
        self.assertEqual(so({"_SYSTEMD_UNIT": "nginx.service"}, "nginx"), "nginx.service")
        self.assertEqual(so({"_SYSTEMD_UNIT": "init.scope"}, "systemd"), "systemd")
        self.assertEqual(so({"_SYSTEMD_USER_UNIT": "app.service"}, "app"), "app.service")
        # real user services also carry the user manager's system unit
        user = {"_SYSTEMD_UNIT": "user@1000.service", "_SYSTEMD_USER_UNIT": "app.service"}
        self.assertEqual(so(user, "app"), "app.service")
        manager = {"_SYSTEMD_UNIT": "user@1000.service", "_SYSTEMD_USER_UNIT": "init.scope"}
        self.assertEqual(so(manager, "systemd"), "user@<N>.service")
        self.assertEqual(so({"_SYSTEMD_UNIT": "session-12.scope"}, "sshd"), "session-<N>.scope")
        self.assertEqual(so({}, "worker2"), "worker<N>")
        self.assertEqual(so({}, ""), "unknown")
        self.assertEqual(so({"_SYSTEMD_UNIT": ["a1.service", "b.service"]}, "x"), "a<N>.service")

    def test_entry_priority(self):
        for value, want in (("0", 0), ("3", 3), ("7", 7), (["4", "5"], 4), (None, 6), ("x", 6), ("-1", 6), ("8", 6)):
            with self.subTest(value=value):
                self.assertEqual(logfilter.entry_priority({"PRIORITY": value}), want)
        self.assertEqual(logfilter.entry_priority({}), 6)

    def test_one_line(self):
        self.assertEqual(logfilter.one_line("a\nb\nc"), "a | b | c")
        self.assertEqual(logfilter.one_line("x" * 400), "x" * 400)
        self.assertEqual(logfilter.one_line("x" * 401), "x" * 400 + " …")
        self.assertEqual(logfilter.one_line("abcdef", limit=3), "abc …")
        # only the first limit + 1 characters are replaced; the cut is the same as replacing everything
        self.assertEqual(logfilter.one_line("abcd\n" + "x" * 10, limit=4), "abcd …")
        self.assertEqual(logfilter.one_line("abc\nd", limit=4), "abc  …")

    def test_printable(self):
        pr = logfilter.printable
        self.assertEqual(pr("a\rb\nc"), "a\\rb\\nc")
        self.assertEqual(pr("\x1b[2Kx\x7f\x85"), "\\x1b[2Kx\\x7f\\x85")
        self.assertEqual(pr("a\u200bb\u2028c\u2029d\U000e0041"), "a\\u200bb\\u2028c\\u2029d\\U000e0041")
        for kept in ("plain", "a\tb", r"dev-disk-by\x2duuid.device", "käyttäjä ✓ 😀", "a\u00a0b"):
            with self.subTest(kept=kept):
                self.assertEqual(pr(kept), kept)
        for sep in "\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029":  # every str.splitlines() separator
            with self.subTest(sep=sep):
                self.assertEqual(pr(f"a{sep}b").splitlines(), [pr(f"a{sep}b")])
        out = pr("".join(map(chr, range(sys.maxunicode + 1))))
        self.assertEqual(len(out.splitlines()), 1)
        self.assertEqual([c for c in out if c != "\t" and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")], [])

    def test_one_line_escapes_and_limits_escaped_text(self):
        self.assertEqual(logfilter.one_line("a\rb\nc\x1b"), "a\\rb | c\\x1b")
        self.assertEqual(logfilter.one_line("\x1b" * 100), "\\x1b" * 100)
        self.assertEqual(logfilter.one_line("\x1b" * 101), "\\x1b" * 100 + " …")
        self.assertEqual(logfilter.one_line("ab\x1b", limit=4), "ab\\x …")

    def test_one_line_large_input(self):
        def escape_all(s):
            s = s.replace("\n", " | ").translate(logfilter.escape_table())
            return s if len(s) <= 400 else s[:400] + " …"

        n = 1_000_000
        for msg in ("x" * n, "\x1b" * n, "\u200b" * n, "\U000e0041" * n, "😀" + "\n\r" * (n // 2)):
            with self.subTest(msg=msg[:2]):
                self.assertEqual(logfilter.one_line(msg), escape_all(msg))

    def test_clip_source(self):
        clip, limit = logfilter.clip, logfilter.SOURCE_LIMIT
        longest = logfilter.source_of({"_SYSTEMD_UNIT": "1a" * 125 + ".swap"}, "x")  # 255-character unit name
        self.assertEqual(len(longest), 505)
        for label in (longest, r"dev-disk-by\x2duuid-<N>.device", "session-<N>.scope", "kernel"):
            with self.subTest(label=label):
                self.assertEqual(clip(label, limit), label)
        self.assertEqual(clip("a\nb\rc", limit), "a\\nb\\rc")
        self.assertEqual(clip("y" * limit, limit), "y" * limit)
        self.assertEqual(clip("y" * (limit + 1), limit), "y" * limit + " …")
        self.assertEqual(clip("\U000e0041" * 1_000_000, limit), ("\\U000e0041" * 52)[:limit] + " …")

    def test_write_atomic(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "host", "cursor")
            logfilter.write_atomic(path, "first")
            logfilter.write_atomic(path, "second")
            self.assertEqual(logfilter.read_file(path), "second")
            with self.assertRaises(UnicodeEncodeError):
                logfilter.write_atomic(path, "bad \ud800")
            self.assertEqual(logfilter.read_file(path), "second")
            self.assertEqual(os.listdir(os.path.dirname(path)), ["cursor"])

    def test_write_atomic_without_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "host", "report.txt")
            logfilter.write_atomic(path, "first", overwrite=False)
            self.assertEqual(logfilter.read_file(path), "first")
            with self.assertRaises(FileExistsError):
                logfilter.write_atomic(path, "second", overwrite=False)
            self.assertEqual(logfilter.read_file(path), "first")
            self.assertEqual(os.listdir(os.path.dirname(path)), ["report.txt"])

    def test_render_report_marks_patterns_not_in_seen_new(self):
        patterns = {}
        for i in range(50):
            msg = f"warning {chr(97 + i % 26)}{chr(97 + i // 26)}"
            logfilter.add_entry(patterns, {}, {"ident": "app", "msg": msg, "prio": 4, "ts": BASE_TS}, [])
        stats = {"patterns": patterns, "by_prio": Counter({4: 50}), "total": 50, "noise": 0, "left_out": 0}
        stats.update(first_ts=BASE_TS, last_ts=BASE_TS)
        seen = dict.fromkeys(list(patterns)[:20], "2026-10-01T00:00:00+03:00")
        report = logfilter.render_report("palvelin", "normal", stats, seen)
        lines = report.splitlines()
        # each pattern's template, mapped to whether its heading (the line before) is marked new
        marked = {
            line.removeprefix("  pattern: "): "[NEW]" in lines[i - 1]
            for i, line in enumerate(lines)
            if line.startswith("  pattern: ")
        }
        self.assertEqual(marked, {p["template"]: k not in seen for k, p in patterns.items()})
        self.assertIn("(0 with rule matches, 30 new)", report)
        self.assertNotIn("note: no saved patterns", report)


class ReadJournalTest(unittest.TestCase):
    def test_output_fields_cover_every_field_read(self):
        with open(SCRIPT, encoding="utf-8") as f:
            used = set(re.findall(r'entry\.get\("(\w+)"', f.read()))
        always = {"__CURSOR", "__REALTIME_TIMESTAMP"}  # journalctl --output=json always prints these
        self.assertEqual(used - always, set(logfilter.JOURNAL_FIELDS))

    def test_journalctl_killed_and_closed_on_error(self):
        script = "import sys\nfor i in range(100000):\n    print('{}')\n"
        procs = []
        real_popen = subprocess.Popen

        def popen(*args, **kwargs):
            procs.append(real_popen(*args, **kwargs))
            return procs[-1]

        with (
            mock.patch.object(logfilter, "read_entry", side_effect=RuntimeError("boom")),
            mock.patch.object(logfilter.subprocess, "Popen", popen),
            self.assertRaisesRegex(RuntimeError, "boom"),
        ):
            logfilter.read_journal([sys.executable, "-c", script], {})
        [proc] = procs
        self.assertLess(proc.returncode, 0)  # killed (it was blocked writing) and waited for
        self.assertTrue(proc.stdout.closed)


if __name__ == "__main__":
    unittest.main()
