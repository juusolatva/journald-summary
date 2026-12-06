"""End-to-end runs of main() when reports, replies, the server or writes fail."""

import os
import sys
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyze_support import (
    MainBase,
    closed_port_url,
    context_full,
    http_error,
    no_message,
    ok,
    raw,
    schema_invalid,
)

import analyze


class MainFailureTest(MainBase):
    """Failures skip a report, give up on an old one, or stop the run."""

    def test_bad_replies_for_one_report(self):
        # first report (oldest) gets three invalid replies, the rest succeed
        self.start_server(schema_invalid(), schema_invalid(), schema_invalid(), ok())
        self.add_report("palvelin", "20261001-000000")
        self.add_report("palvelin", "20261002-000000")
        self.add_report("vakoilu", "20261001-000000")
        rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertEqual(len(self.requests), 5)
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", "20261001-000000")))
        self.assertTrue(os.path.exists(self.analysis_path("palvelin", "20261002-000000")))
        self.assertTrue(os.path.exists(self.analysis_path("vakoilu", "20261001-000000")))
        self.assertIn("palvelin/20261001-000000: reply does not match the schema", err)
        self.assertNotIn("stopping", err)
        self.assertEqual(out.splitlines(), ["palvelin/20261002-000000: analyzed", "vakoilu/20261001-000000: analyzed"])

    def test_context_full_skips_report_without_retries(self):
        self.start_server(context_full(), ok())
        self.add_report("palvelin", "20261001-000000")
        self.add_report("palvelin", "20261002-000000")
        rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertEqual(len(self.requests), 2)
        self.assertIn("palvelin/20261001-000000: context window full", err)
        self.assertEqual(out, "palvelin/20261002-000000: analyzed\n")
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", "20261001-000000")))

    def test_reply_without_message_skips_report(self):
        # a reply without a message is a bad reply for this report, not a reason to stop
        self.start_server(no_message(), no_message(), no_message(), ok())
        self.add_report("palvelin", "20261001-000000")
        self.add_report("palvelin", "20261002-000000")
        rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertEqual(len(self.requests), 4)
        self.assertNotIn("stopping", err)
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", "20261001-000000")))
        self.assertEqual(out, "palvelin/20261002-000000: analyzed\n")

    def test_damaged_report_is_not_healthy(self):
        self.start_server(ok())
        d = os.path.join(self.report_dir, "palvelin")
        os.mkdir(d)
        for stamp, text in (("20261001-000000", ""), ("20261002-000000", "garbage\nmore garbage\n")):
            with open(os.path.join(d, f"{stamp}.txt"), "w", encoding="utf-8") as f:
                f.write(text)
        self.add_report("palvelin", "20261003-000000")
        rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertEqual(err.count("not a logfilter report: header missing"), 2)
        self.assertEqual(out, "palvelin/20261003-000000: analyzed\n")
        self.assertEqual(len(self.requests), 1)
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", "20261001-000000")))
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", "20261002-000000")))

    def test_damaged_report_given_up_when_old(self):
        self.start_server(ok())
        d = os.path.join(self.report_dir, "palvelin")
        os.mkdir(d)
        with open(os.path.join(d, "20261001-000000.txt"), "w", encoding="utf-8") as f:
            f.write("")
        with mock.patch.object(analyze, "GIVE_UP_DAYS", 3):
            rc, _, _ = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("Gave up after 3 days: not a logfilter report", self.read_analysis("palvelin", "20261001-000000"))
        self.assertEqual(self.requests, [])

    def test_unencodable_reply_does_not_stop(self):
        bad = raw('{"summary": "\\ud800", "issues": []}')
        self.start_server(bad, bad, bad, ok())
        self.add_report("palvelin", "20261001-000000")
        self.add_report("palvelin", "20261002-000000")
        rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("palvelin/20261001-000000: reply does not match the schema", err)
        self.assertEqual(out, "palvelin/20261002-000000: analyzed\n")
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", "20261001-000000")))

    def test_unreadable_report_does_not_stop(self):
        self.start_server(ok())
        os.makedirs(os.path.join(self.report_dir, "palvelin", "20261001-000000.txt"))  # open() fails
        self.add_report("palvelin", "20261002-000000")
        rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("palvelin/20261001-000000: cannot read report: ", err)
        self.assertNotIn("stopping", err)
        self.assertEqual(out, "palvelin/20261002-000000: analyzed\n")
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", "20261001-000000")))

    def test_gives_up_on_old_failing_report(self):
        recent = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.start_server(*[schema_invalid()] * 6)
        self.add_report("palvelin", "20261001-000000")
        self.add_report("palvelin", recent)
        with mock.patch.object(analyze, "GIVE_UP_DAYS", 3):
            rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("palvelin/20261001-000000: older than 3 days, gave up", err)
        self.assertNotIn(f"palvelin/{recent}: older", err)
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", recent)))
        self.assertEqual(
            self.read_analysis("palvelin", "20261001-000000"),
            "=== palvelin 20261001-000000 ===\nmodel: -\nchunks: 0\nsummary: Analysis failed.\n\n"
            "[medium] Report could not be analyzed\n"
            "  Gave up after 3 days: reply does not match the schema. Read the report itself.\n",
        )

    def test_write_failure_does_not_stop(self):
        self.start_server(*[schema_invalid()] * 3, ok(), ok())
        self.add_report("palvelin", "20261001-000000")  # gives up, but the write fails
        self.add_report("palvelin", "20261002-000000")  # analyzed, but the write fails
        self.add_report("vakoilu", "20261001-000000")
        real = analyze.write_atomic

        def write(path, content):
            if f"{os.sep}palvelin{os.sep}" in path:
                raise PermissionError("read-only")
            real(path, content)

        with mock.patch.object(analyze, "GIVE_UP_DAYS", 3), mock.patch.object(analyze, "write_atomic", write):
            rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertEqual(out, "vakoilu/20261001-000000: analyzed\n")
        for stamp in ("20261001-000000", "20261002-000000"):
            self.assertIn(f"palvelin/{stamp}: cannot write analysis: read-only", err)
        self.assertNotIn("gave up", err)
        self.assertNotIn("stopping", err)
        self.assertEqual(
            self.all_files(),
            sorted(
                [
                    "palvelin/20261001-000000.txt",
                    "palvelin/20261002-000000.txt",
                    "vakoilu/20261001-000000.analysis.txt",
                    "vakoilu/20261001-000000.txt",
                ]
            ),
        )

    def test_does_not_give_up_when_unreachable(self):
        self.add_report("palvelin", "20261001-000000")
        with mock.patch.object(analyze, "GIVE_UP_DAYS", 3):
            rc, _, err = self.run_main(url=closed_port_url())
        self.assertEqual(rc, 1)
        self.assertIn("stopping", err)
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", "20261001-000000")))

    def test_unreachable_server(self):
        self.add_report("palvelin", "20261001-000000")
        self.add_report("vakoilu", "20261001-000000")
        rc, out, err = self.run_main(url=closed_port_url())
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("palvelin/20261001-000000:", err)
        self.assertIn("stopping", err)
        self.assertNotIn("vakoilu", err)
        self.assertFalse(any(f.endswith(".analysis.txt") for f in self.all_files()))

    def test_unreachable_stops_after_first_llm_report(self):
        # oldest-first per host, hosts sorted: palvelin empty, palvelin full, seuranta empty
        self.add_report("palvelin", "20261001-000000", n_patterns=0)
        self.add_report("palvelin", "20261002-000000")
        self.add_report("seuranta", "20261001-000000", n_patterns=0)
        rc, out, err = self.run_main(url=closed_port_url())
        self.assertEqual(rc, 1)
        self.assertEqual(out, "palvelin/20261001-000000: analyzed\n")
        self.assertTrue(os.path.exists(self.analysis_path("palvelin", "20261001-000000")))
        self.assertFalse(os.path.exists(self.analysis_path("palvelin", "20261002-000000")))
        self.assertFalse(os.path.exists(self.analysis_path("seuranta", "20261001-000000")))
        self.assertEqual(err.count("stopping"), 1)

    def test_http_error_stops(self):
        self.start_server(http_error(404))
        self.add_report("palvelin", "20261001-000000")
        self.add_report("palvelin", "20261002-000000")
        rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("stopping", err)
        self.assertEqual(len(self.requests), 3)  # three attempts for the first report only
        self.assertFalse(any(f.endswith(".analysis.txt") for f in self.all_files()))


if __name__ == "__main__":
    unittest.main()
