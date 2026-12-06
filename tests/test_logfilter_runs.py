"""End-to-end runs: normal and preview mode, CLI, --report-dir and several hosts."""

import json
import os
import sys
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logfilter_support import BASE_TS, E2EBase, entry, journalctl_calls

import logfilter


class NormalModeTest(E2EBase):
    def first_entries(self):
        return [
            entry(1, "disk check failed code 5", prio=3),
            entry(2, "cache nearly full", prio=4),
            entry(3, "routine info message", prio=6),
        ]

    def test_first_run(self):
        self.set_entries(self.first_entries())
        res = self.run_lf("palvelin")
        self.assertOk(res)
        calls = journalctl_calls(self.bin)
        self.assertEqual(len(calls), 1)
        self.assertIn(f"--since={logfilter.INITIAL_SINCE}", calls[0])
        self.assertFalse(any(a.startswith("--after-cursor") for a in calls[0]))
        self.assertIn("--output=json", calls[0])
        self.assertIn("--all", calls[0])
        self.assertIn("--output-fields=" + ",".join(logfilter.JOURNAL_FIELDS), calls[0])
        self.assertFalse(any(a.startswith("--directory") for a in calls[0]))

        out = res.stdout
        self.assertIn(f"mode: normal (first run, since {logfilter.INITIAL_SINCE})", out)
        self.assertIn("entries read: 3  (err=1 warning=1 info=1)", out)
        self.assertIn("selected: 2 entries in 2 patterns (0 with rule matches, 2 new)", out)
        self.assertIn("note: no saved patterns for this host yet, so every pattern is marked new", out)
        heads = self.pattern_lines(out)
        self.assertEqual(len(heads), 2)
        for h in heads:
            self.assertIn("[NEW]", h)

        self.assertEqual(self.read_state("cursor"), "s=synthetic;i=3")
        seen = json.loads(self.read_state("seen.json"))
        self.assertEqual(len(seen), 2)
        for v in seen.values():
            self.assertIsNotNone(datetime.fromisoformat(v).tzinfo, v)
        self.assertEqual(sorted(os.listdir(os.path.join(self.state, "palvelin"))), ["cursor", "seen.json"])

    def test_second_run_continues_from_cursor(self):
        first = self.first_entries()
        self.set_entries(first)
        self.assertOk(self.run_lf("palvelin"))
        # old first-seen times, so overwriting them is detectable even within the same second
        seen1 = {k: "2000-01-01T00:00:00+00:00" for k in json.loads(self.read_state("seen.json"))}
        with open(self.state_path("seen.json"), "w", encoding="utf-8") as f:
            json.dump(seen1, f)

        second = [
            entry(4, "disk check failed code 7", prio=3),  # same pattern as entry 1
            entry(5, "brand new warning", prio=4),
            entry(6, "another info", prio=6),
        ]
        self.set_entries(first + second)
        res = self.run_lf("palvelin")
        self.assertOk(res)
        calls = journalctl_calls(self.bin)
        self.assertEqual(len(calls), 2)
        self.assertIn("--after-cursor=s=synthetic;i=3", calls[1])
        self.assertFalse(any(a.startswith("--since") for a in calls[1]))

        out = res.stdout
        self.assertIn("mode: normal (after saved cursor)", out)
        self.assertIn("entries read: 3  (err=1 warning=1 info=1)", out)
        self.assertIn("selected: 2 entries in 2 patterns (0 with rule matches, 1 new)", out)
        self.assertNotIn("note: no saved patterns", out)
        self.assertNotIn("[NEW]", self.pattern_line(out, "disk check failed code <N>"))
        self.assertIn("[NEW]", self.pattern_line(out, "brand new warning"))
        self.assertNotIn("cache nearly full", out)

        self.assertEqual(self.read_state("cursor"), "s=synthetic;i=6")
        seen2 = json.loads(self.read_state("seen.json"))
        self.assertEqual(len(seen2), 3)
        for k, v in seen1.items():
            self.assertEqual(seen2[k], v)
        (new_ts,) = [v for k, v in seen2.items() if k not in seen1]
        self.assertNotEqual(new_ts, "2000-01-01T00:00:00+00:00")
        datetime.fromisoformat(new_ts)

    def test_zero_entries(self):
        entries = self.first_entries()
        self.set_entries(entries)
        self.assertOk(self.run_lf("palvelin"))
        cursor_before = self.read_state("cursor")
        seen_before = json.loads(self.read_state("seen.json"))
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertIn("range: no entries", res.stdout)
        self.assertEqual(json.loads(self.read_state("seen.json")), seen_before)
        self.assertIn("entries read: 0  (none)", res.stdout)
        self.assertIn("selected: 0 entries in 0 patterns (0 with rule matches, 0 new)", res.stdout)
        self.assertEqual(self.read_state("cursor"), cursor_before)

    def test_damaged_seen_json_is_replaced(self):
        for damaged in (b"{not json", b"[]", b"\xff\xfe"):
            with self.subTest(damaged=damaged):
                os.makedirs(os.path.dirname(self.state_path("seen.json")), exist_ok=True)
                with open(self.state_path("seen.json"), "wb") as f:
                    f.write(damaged)
                self.set_entries(self.first_entries())
                res = self.run_lf("palvelin", "--since=1 hour ago")
                self.assertOk(res)
                self.assertIn("warning: ignoring damaged ", res.stderr)
                with open(self.state_path("seen.json"), "rb") as f:
                    self.assertEqual(f.read(), damaged)  # preview mode leaves it alone

                res = self.run_lf("palvelin")
                self.assertOk(res)
                self.assertIn("warning: ignoring damaged ", res.stderr)
                self.assertIn("note: no saved patterns for this host yet", res.stdout)
                self.assertEqual(len(json.loads(self.read_state("seen.json"))), 2)
                os.unlink(self.state_path("cursor"))

    def test_zero_entries_first_run_writes_no_cursor(self):
        self.set_entries([])
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertIn("range: no entries", res.stdout)
        self.assertFalse(os.path.exists(self.state_path("cursor")))


class PreviewModeTest(E2EBase):
    def test_no_state_written_in_empty_state_dir(self):
        self.set_entries([entry(1, "a warning", prio=4)])
        res = self.run_lf("palvelin", "--since=1 hour ago")
        self.assertOk(res)
        self.assertIn("mode: preview (since 1 hour ago; state not updated)", res.stdout)
        self.assertIn("[NEW]", res.stdout)
        self.assertFalse(os.path.exists(self.state))
        call = journalctl_calls(self.bin)[0]
        self.assertIn("--since=1 hour ago", call)
        self.assertFalse(any(a.startswith("--after-cursor") for a in call))

    def test_existing_state_unchanged_and_used_for_new(self):
        old = [entry(1, "old warning", prio=4), entry(2, "other", prio=6)]
        self.set_entries(old)
        self.assertOk(self.run_lf("palvelin"))
        with open(self.state_path("cursor"), "rb") as f:
            cursor = f.read()
        with open(self.state_path("seen.json"), "rb") as f:
            seen = f.read()
        files = sorted(os.listdir(os.path.join(self.state, "palvelin")))

        self.set_entries(old + [entry(3, "fresh warning", prio=4)])
        res = self.run_lf("palvelin", "--since=2 days ago")
        self.assertOk(res)
        call = journalctl_calls(self.bin)[1]
        self.assertIn("--since=2 days ago", call)
        self.assertFalse(any(a.startswith("--after-cursor") for a in call))
        self.assertIn("entries read: 3", res.stdout)
        self.assertNotIn("[NEW]", self.pattern_line(res.stdout, "old warning"))
        self.assertIn("[NEW]", self.pattern_line(res.stdout, "fresh warning"))
        self.assertNotIn("note: no saved patterns", res.stdout)

        with open(self.state_path("cursor"), "rb") as f:
            self.assertEqual(f.read(), cursor)
        with open(self.state_path("seen.json"), "rb") as f:
            self.assertEqual(f.read(), seen)
        self.assertEqual(sorted(os.listdir(os.path.join(self.state, "palvelin"))), files)


class CliTest(E2EBase):
    def test_since_with_report_dir_rejected(self):
        res = self.run_lf("palvelin", "--since=1 hour ago", f"--report-dir={self.reports}")
        self.assertEqual(res.returncode, 2)
        self.assertIn("--report-dir cannot be used with --since", res.stderr)
        self.assertEqual(journalctl_calls(self.bin), [])
        self.assertFalse(os.path.exists(self.reports))

    def test_empty_since_with_report_dir_rejected(self):
        res = self.run_lf("palvelin", "--since=", f"--report-dir={self.reports}")
        self.assertEqual(res.returncode, 2)
        self.assertIn("--report-dir cannot be used with --since", res.stderr)
        self.assertEqual(journalctl_calls(self.bin), [])
        self.assertFalse(os.path.exists(self.reports))

    def test_repeated_host_processed_once(self):
        self.set_entries([entry(1, "a warning", prio=4)])
        res = self.run_lf("palvelin", "palvelin", f"--report-dir={self.reports}")
        self.assertOk(res)
        self.assertEqual(len(journalctl_calls(self.bin)), 1)
        self.assertEqual(len(os.listdir(os.path.join(self.reports, "palvelin"))), 1)

    def test_unknown_host_rejected(self):
        res = self.run_lf("palvelin", "nosuchhost")
        self.assertEqual(res.returncode, 2)
        self.assertIn("unknown host(s): nosuchhost", res.stderr)
        self.assertEqual(journalctl_calls(self.bin), [])
        self.assertFalse(os.path.exists(self.state))


class ReportDirTest(E2EBase):
    def test_report_written_and_state_saved(self):
        self.set_entries([entry(1, "a warning", prio=4)])
        start = datetime.now().replace(microsecond=0)
        res = self.run_lf("palvelin", f"--report-dir={self.reports}")
        end = datetime.now()
        self.assertOk(res)
        self.assertEqual(res.stdout, "")
        files = os.listdir(os.path.join(self.reports, "palvelin"))
        self.assertEqual(len(files), 1)
        self.assertRegex(files[0], r"^\d{8}-\d{6}\.txt$")
        stamp = datetime.strptime(files[0], "%Y%m%d-%H%M%S.txt")
        self.assertTrue(start <= stamp <= end, (start, stamp, end))
        self.assertEqual(sorted(os.listdir(os.path.join(self.state, "palvelin"))), ["cursor", "seen.json"])
        with open(os.path.join(self.reports, "palvelin", files[0]), encoding="utf-8") as f:
            content = f.read()
        self.assertTrue(content.startswith("=== palvelin ===\n"))
        self.assertIn("a warning", content)
        self.assertEqual(self.read_state("cursor"), "s=synthetic;i=1")
        self.assertTrue(os.path.exists(self.state_path("seen.json")))

    def test_control_characters_do_not_forge_report_lines(self):
        fake = "\rcrit fake.service x1\r  example: fake\x1b[2K"
        self.set_entries(
            [
                entry(1, f"real{fake}", prio=3),
                entry(2, "unit warning", prio=4, unit=f"evil.service\n{fake}"),
                entry(3, "ident warning", prio=4, ident=f"evil\u2028{fake}", unit=None),
                entry(4, "long ident", prio=4, ident="z" * 100_000, unit=None),
            ]
        )
        self.assertOk(self.run_lf("palvelin", f"--report-dir={self.reports}"))
        [name] = os.listdir(os.path.join(self.reports, "palvelin"))
        with open(os.path.join(self.reports, "palvelin", name), encoding="utf-8") as f:  # universal newlines
            content = f.read()
        lines = content.splitlines()
        in_template = r"\rcrit fake.service x1\r  example: fake\x1b[<N>"
        in_source = r"\rcrit fake.service x<N>\r  example: fake\x1b[<N>K"

        def block(n, prio, source, template, example):
            ts = logfilter.fmt_ts(BASE_TS + n * 1_000_000)
            return [f"[NEW] {prio} {source} x1  {ts} -> {ts}", f"  pattern: {template}", f"  example: {example}"]

        expected = (
            block(1, "err", "app.service", f"real{in_template}", r"real\rcrit fake.service x1\r  example: fake\x1b[2K")
            + block(2, "warning", rf"evil.service\n{in_source}", "unit warning", "unit warning")
            + block(3, "warning", rf"evil\u2028{in_source}", "ident warning", "ident warning")
            + block(4, "warning", "z" * logfilter.SOURCE_LIMIT + " …", "long ident", "long ident")
        )
        self.assertEqual(lines[lines.index("") + 1 : -1], expected)
        self.assertNotRegex(content, r"[\x00-\x08\x0b-\x1f\x7f\u2028]")

    def test_existing_report_not_replaced(self):
        """A second run in the same second must not replace the first report, whose entries the cursor has passed."""

        class SameSecond(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime(2026, 10, 7, 12, 0, 0, tzinfo=tz)

        self.set_entries([entry(1, "a warning", prio=4)])
        args = ("palvelin", None, self.state, self.reports)
        with mock.patch.dict(os.environ, PATH=self.env["PATH"]), mock.patch.object(logfilter, "datetime", SameSecond):
            logfilter.process_host(*args)
            report = os.path.join(self.reports, "palvelin", "20261007-120000.txt")
            with open(report, encoding="utf-8") as f:
                first = f.read()
            self.assertIn("a warning", first)
            cursor, seen = self.read_state("cursor"), self.read_state("seen.json")
            self.set_entries([entry(1, "a warning", prio=4), entry(2, "another warning", prio=4)])
            with self.assertRaises(FileExistsError):
                logfilter.process_host(*args)
        with open(report, encoding="utf-8") as f:
            self.assertEqual(f.read(), first)
        self.assertEqual(os.listdir(os.path.join(self.reports, "palvelin")), ["20261007-120000.txt"])
        # no state saved, so the next run reports entry 2
        self.assertEqual(self.read_state("cursor"), cursor)
        self.assertEqual(self.read_state("seen.json"), seen)

    def test_report_write_failure_saves_no_state(self):
        self.set_entries([entry(1, "a warning", prio=4)])
        blocker = os.path.join(self._tmp.name, "not-a-dir")
        with open(blocker, "w", encoding="utf-8") as f:
            f.write("x")
        res = self.run_lf("palvelin", f"--report-dir={blocker}")
        self.assertEqual(res.returncode, 1)
        self.assertIn("palvelin: ", res.stderr)
        self.assertEqual(res.stdout, "")
        self.assertFalse(os.path.exists(self.state_path("cursor")))
        self.assertFalse(os.path.exists(self.state_path("seen.json")))

    def test_report_write_failure_keeps_existing_state(self):
        self.set_entries([entry(1, "a warning", prio=4)])
        self.assertOk(self.run_lf("palvelin"))
        cursor = self.read_state("cursor")
        seen = self.read_state("seen.json")
        self.set_entries([entry(1, "a warning", prio=4), entry(2, "new warning", prio=4)])
        blocker = os.path.join(self._tmp.name, "not-a-dir")
        with open(blocker, "w", encoding="utf-8") as f:
            f.write("x")
        res = self.run_lf("palvelin", f"--report-dir={blocker}")
        self.assertEqual(res.returncode, 1)
        self.assertEqual(self.read_state("cursor"), cursor)
        self.assertEqual(self.read_state("seen.json"), seen)


class MultiHostTest(E2EBase):
    def test_failure_of_one_host(self):
        for i, host in enumerate(logfilter.HOSTS):
            self.set_entries([entry(10 * i + 1, f"warning from {host}", prio=4, _HOSTNAME=host)], host=host)
        res = self.run_lf(fail_host="vakoilu")
        self.assertEqual(res.returncode, 1)
        self.assertIn("vakoilu: journalctl exited with status 3", res.stderr)
        self.assertIn("=== palvelin ===", res.stdout)
        self.assertIn("=== seuranta ===", res.stdout)
        self.assertNotIn("=== vakoilu ===", res.stdout)
        self.assertIn("warning from seuranta", res.stdout)
        self.assertNotIn("warning from vakoilu", res.stdout)
        for host, n in (("palvelin", 1), ("seuranta", 21)):
            with self.subTest(host=host):
                self.assertEqual(self.read_state("cursor", host), f"s=synthetic;i={n:x}")
                self.assertEqual(len(json.loads(self.read_state("seen.json", host))), 1)
        self.assertFalse(os.path.exists(os.path.join(self.state, "vakoilu")))

        calls = journalctl_calls(self.bin)
        self.assertEqual(len(calls), len(logfilter.HOSTS))
        local = [c for c in calls if not any(a.startswith("_HOSTNAME=") for a in c)]
        self.assertEqual(len(local), 1)
        self.assertFalse(any(a.startswith("--directory") for a in local[0]))
        for host in ("vakoilu", "seuranta"):
            with self.subTest(host=host):
                call = [c for c in calls if f"_HOSTNAME={host}" in c]
                self.assertEqual(len(call), 1)
                self.assertIn("--directory=/var/log/journal/remote", call[0])
                self.assertIn("--output=json", call[0])


if __name__ == "__main__":
    unittest.main()
