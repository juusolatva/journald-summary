"""End-to-end filtering order, normalization in reports and the report format."""

import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logfilter_support import BASE_TS, E2EBase, entry, kernel

import logfilter


class FilteringTest(E2EBase):
    def test_rule_overrides_noise(self):
        self.set_entries(
            [
                entry(1, "s6-rc: info: service x: Failed with result 'exit-code'", prio=6),
                entry(2, "s6-rc: info: service y successfully started", prio=6),
            ]
        )
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertIn("dropped as noise: 1", res.stdout)
        head = self.pattern_line(res.stdout, "Failed with result")
        self.assertTrue(head.startswith("[rule:unit_failed] [NEW] info "), head)
        self.assertIn("(1 with rule matches, 1 new)", res.stdout)

    def test_long_lines_repeating_rule_words(self):
        # with backtracking regexes these took hours; run_lf's timeout fails the test if matching is slow again
        self.set_entries(
            [
                entry(1, "remount " * 50_000, prio=6),
                kernel(2, "EDAC " * 50_000, prio=6),
                entry(3, "remount " * 50_000 + "read-only", prio=6),
                kernel(4, "EDAC " * 50_000 + "error", prio=6),
            ]
        )
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertIn("selected: 2 entries in 2 patterns (2 with rule matches, 2 new)", res.stdout)
        self.assertIn("[rule:fs_readonly] [NEW] info app.service x1", res.stdout)
        self.assertIn("[rule:hardware] [NEW] info kernel x1", res.stdout)

    def test_out_of_range_priority_is_info(self):
        self.set_entries([entry(1, "negative", prio=-1), entry(2, "facility added", prio=134)])
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertIn("entries read: 2  (info=2)", res.stdout)
        self.assertIn("selected: 0 entries in 0 patterns", res.stdout)

    def test_noise_dropped_regardless_of_priority(self):
        self.set_entries(
            [
                entry(1, '{"level":"info","msg":"x"}', prio=3),
                entry(2, "pam_unix(sudo:auth): conversation failed", prio=2, ident="sudo", unit=None),
                # matches ALWAYS_INCLUDE as well as NOISE: NOISE wins
                entry(3, "Startup finished in 1s (kernel) pam_unix(sudo:auth): x", prio=6),
                kernel(4, "[UFW BLOCK] IN=eth0 SRC=192.0.2.9", prio=0),
                entry(5, "real problem", prio=3),
            ]
        )
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertIn("dropped as noise: 4", res.stdout)
        self.assertIn("selected: 1 entries in 1 patterns", res.stdout)
        self.assertIn("real problem", res.stdout)
        self.assertNotIn("UFW", res.stdout)

    def test_priority_selection(self):
        self.set_entries(
            [
                entry(1, "warn message", prio=4),
                entry(2, "notice message", prio=5),
                entry(3, "info message", prio=6),
                entry(
                    4,
                    "Startup finished in 2.5s (kernel) + 3s (userspace) = 5.5s.",
                    prio=6,
                    ident="systemd",
                    unit="init.scope",
                ),
                entry(5, "missing prio message", prio=None),
                entry(6, "garbage prio message", PRIORITY="bogus"),
                entry(7, "emerg message", prio=0),
            ]
        )
        res = self.run_lf("palvelin")
        self.assertOk(res)
        out = res.stdout
        self.assertIn("entries read: 7  (emerg=1 warning=1 notice=1 info=4)", out)
        self.assertIn("dropped as noise: 0", out)
        self.assertIn("selected: 3 entries in 3 patterns", out)
        self.assertIn("warn message", out)
        self.assertIn("emerg message", out)
        for gone in ("notice message", "info message", "missing prio", "garbage prio"):
            self.assertNotIn(gone, out)
        head = self.pattern_line(out, "Startup finished")
        self.assertIn(" info systemd x1", head)

    def test_normalization_collapses_patterns(self):
        tpl = "peer {ip4} {ip6} mac {mac} id {uuid} at {hexv} {hexb} n={n} {ts} {clock}"
        values = [
            (
                "192.0.2.10",
                "2001:db8::1",
                "00:11:22:33:44:55",
                "123e4567-e89b-12d3-a456-426614174000",
                "0x1f",
                "a1b2c3d4e5",
                "15ms",
                "2026-10-21T10:00:00Z",
                "10:00:00",
            ),
            (
                "198.51.100.7",
                "2001:db8:1::2",
                "66:77:88:99:aa:bb",
                "00000000-1111-2222-3333-44444444abcd",
                "0xFFFF",
                "0123456789abcdef",
                "2048kB",
                "2026-10-22 11:22:33.5+03:00",
                "23:59:59",
            ),
            (
                "192.0.2.10",
                "2001:db8::1",
                "00:11:22:33:44:56",
                "123e4567-e89b-12d3-a456-426614174001",
                "0x2",
                "ffff0000a",
                "7",
                "2026-10-23T01:02:03",
                "1:02:03",
            ),
        ]
        keys = ("ip4", "ip6", "mac", "uuid", "hexv", "hexb", "n", "ts", "clock")
        self.set_entries([entry(i + 1, tpl.format(**dict(zip(keys, v))), prio=3) for i, v in enumerate(values)])
        res = self.run_lf("palvelin")
        self.assertOk(res)
        out = res.stdout
        self.assertIn("selected: 3 entries in 1 patterns", out)
        self.assertIn("  pattern: peer <IP> <IP> mac <MAC> id <UUID> at <HEX> <HEX> n=<N> <TIME> <TIME>", out)
        self.assertIn(" x3  ", self.pattern_lines(out)[0])
        self.assertIn("  top IPs: ", out)
        top = next(line for line in out.splitlines() if line.startswith("  top IPs: "))
        m = re.fullmatch(r"  top IPs: (.*) \((\d+) distinct\)", top)
        self.assertIsNotNone(m, top)
        self.assertEqual(m.group(2), "4")
        parts = m.group(1).split(", ")
        self.assertEqual(sorted(parts[:2]), ["192.0.2.10 x2", "2001:db8::1 x2"])
        self.assertEqual(sorted(parts[2:]), ["198.51.100.7 x1", "2001:db8:1::2 x1"])
        # the example is the first message seen
        self.assertIn(f"  example: {tpl.format(**dict(zip(keys, values[0])))}", out)

    def test_no_top_ips_without_ips(self):
        self.set_entries([entry(1, "no address here", prio=3)])
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertNotIn("top IPs", res.stdout)

    def test_binary_and_repeated_fields(self):
        self.set_entries(
            [
                entry(1, list(b"disk sdz: I/O error \xff here"), prio=3),
                entry(
                    2,
                    ["first value", "second value"],
                    PRIORITY=["3", "3"],
                    ident=["myident", "other"],
                    unit=["one.service", "two.service"],
                ),
                kernel(3, list(b"multi\nline kernel"), prio=2),
            ]
        )
        res = self.run_lf("palvelin")
        self.assertOk(res)
        out = res.stdout
        self.assertIn("entries read: 3  (crit=1 err=2)", out)
        self.assertIn("  example: disk sdz: I/O error � here", out)
        self.assertIn("[rule:io_error]", self.pattern_line(out, "I/O error"))
        self.assertIn("  example: first value", out)
        self.assertNotIn("second value", out)
        self.assertIn(" err one.service x1", self.pattern_line(out, "first value"))
        self.assertIn("  example: multi | line kernel", out)
        self.assertIn(" crit kernel x1", self.pattern_line(out, "multi | line kernel"))

    def test_non_json_lines_skipped(self):
        self.set_entries(
            [
                "this is not json",
                entry(1, "valid warning", prio=4),
                "{broken",
                "",
            ]
        )
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertIn("entries read: 1  (warning=1)", res.stdout)
        self.assertIn("valid warning", res.stdout)
        self.assertEqual(self.read_state("cursor"), "s=synthetic;i=1")

    def test_non_object_lines_and_null_cursor_skipped(self):
        self.set_entries(
            ["null", "[]", '"text"', "42", entry(1, "valid warning", prio=4), entry(2, "no cursor", __CURSOR=None)]
        )
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertIn("entries read: 2  (warning=2)", res.stdout)
        self.assertEqual(self.read_state("cursor"), "s=synthetic;i=1")

    def test_clock_stepping_back_keeps_ranges_ordered(self):
        later, earlier = BASE_TS + 100_000_000, BASE_TS + 1_000_000
        self.set_entries(
            [
                entry(1, "same warning", prio=4, __REALTIME_TIMESTAMP=str(later)),
                entry(2, "same warning", prio=4, __REALTIME_TIMESTAMP=str(earlier)),
            ]
        )
        res = self.run_lf("palvelin")
        self.assertOk(res)
        span = f"{logfilter.fmt_ts(earlier)} -> {logfilter.fmt_ts(later)}"
        self.assertIn(f"range: {span}\n", res.stdout)
        self.assertTrue(self.pattern_line(res.stdout, "same warning").endswith(f"  {span}"))

    def test_bad_timestamp_does_not_fail_host(self):
        for value in (None, "abc", ["x"]):
            with self.subTest(value=value):
                self.set_entries([entry(1, "a warning", prio=4, __REALTIME_TIMESTAMP=value)])
                res = self.run_lf("palvelin", "--since=1 day ago")  # preview: no cursor between subtests
                self.assertOk(res)
                self.assertIn("entries read: 1  (warning=1)", res.stdout)
                self.assertIn(f"range: {logfilter.fmt_ts(0)} -> {logfilter.fmt_ts(0)}", res.stdout)


class ReportFormatTest(E2EBase):
    def test_header_order_and_sort_and_size(self):
        self.set_entries([entry(1, "old crit thing", prio=2)])
        self.assertOk(self.run_lf("palvelin"))

        entries = [
            entry(1, "old crit thing", prio=2),
            entry(2, "old crit thing", prio=2),
            entry(3, "new warn single", prio=4),
            entry(4, "new warn triple", prio=4),
            entry(5, "new warn triple", prio=4),
            entry(6, "new warn triple", prio=4),
            entry(7, "new err single", prio=3),
            entry(8, "x.service: Failed with result 'timeout'.", prio=5, ident="systemd", unit="init.scope"),
            entry(9, "noise", prio=6),
        ]
        self.set_entries(entries)
        res = self.run_lf("palvelin", f"--report-dir={self.reports}")
        self.assertOk(res)
        self.assertEqual(res.stdout, "")
        files = os.listdir(os.path.join(self.reports, "palvelin"))
        self.assertEqual(len(files), 1)
        with open(os.path.join(self.reports, "palvelin", files[0]), encoding="utf-8") as f:
            full = f.read()

        lines = full.split("\n")
        self.assertEqual(lines[0], "=== palvelin ===")
        self.assertEqual(lines[1], "mode: normal (after saved cursor)")
        self.assertEqual(
            lines[2], f"range: {logfilter.fmt_ts(BASE_TS + 2_000_000)} -> {logfilter.fmt_ts(BASE_TS + 9_000_000)}"
        )
        self.assertEqual(lines[3], "entries read: 8  (crit=1 err=1 warning=4 notice=1 info=1)")
        self.assertEqual(lines[4], "dropped as noise: 0")
        self.assertEqual(lines[5], "selected: 7 entries in 5 patterns (1 with rule matches, 4 new)")
        self.assertEqual(lines[6], "")

        heads = [lines[i] for i in range(7, 7 + 5 * 3, 3)]
        self.assertTrue(heads[0].startswith("[rule:unit_failed] [NEW] notice systemd x1  "), heads[0])
        self.assertTrue(heads[1].startswith("[NEW] err app.service x1  "), heads[1])
        self.assertTrue(heads[2].startswith("[NEW] warning app.service x3  "), heads[2])
        self.assertTrue(heads[3].startswith("[NEW] warning app.service x1  "), heads[3])
        self.assertTrue(heads[4].startswith("crit app.service x1  "), heads[4])
        self.assertEqual(
            heads[2],
            f"[NEW] warning app.service x3  {logfilter.fmt_ts(BASE_TS + 4_000_000)} -> "
            f"{logfilter.fmt_ts(BASE_TS + 6_000_000)}",
        )
        for i in range(7, 7 + 5 * 3, 3):
            self.assertTrue(lines[i + 1].startswith("  pattern: "), lines[i + 1])
            self.assertTrue(lines[i + 2].startswith("  example: "), lines[i + 2])
        self.assertEqual(lines[8], "  pattern: x.service: Failed with result 'timeout'.")

        self.assertTrue(full.endswith(" characters\n"))
        body, footer = full[:-1].rsplit("\n", 1)
        m = re.fullmatch(r"report size: (\d+) characters", footer)
        self.assertIsNotNone(m, footer)
        self.assertEqual(int(m.group(1)), len(body))

    def test_report_size_on_stdout(self):
        self.set_entries([entry(1, "a warning with ünïcode", prio=4)])
        res = self.run_lf("palvelin")
        self.assertOk(res)
        out = res.stdout
        self.assertTrue(out.endswith("\n\n"))  # print() adds a newline after the report's own
        body, footer = out[:-2].rsplit("\n", 1)
        m = re.fullmatch(r"report size: (\d+) characters", footer)
        self.assertIsNotNone(m, footer)
        self.assertEqual(int(m.group(1)), len(body))


if __name__ == "__main__":
    unittest.main()
