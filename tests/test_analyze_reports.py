"""Reports: splitting and chunking, pending reports, known issues and file helpers."""

import os
import sys
import tempfile
import unittest
from collections import Counter
from datetime import datetime, timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyze_support import (
    make_report,
)

import analyze
import logfilter


class SplitReportTest(unittest.TestCase):
    def test_header_blocks_footer(self):
        text, header, blocks = make_report("palvelin", 3)
        h, b = analyze.split_report(text)
        self.assertEqual(h, header)
        self.assertEqual(b, blocks)
        self.assertNotIn("report size:", h)
        self.assertFalse(any("report size:" in x for x in b))

    def test_block_structure(self):
        text, _, _ = make_report("palvelin", 2)
        _, b = analyze.split_report(text)
        self.assertEqual(len(b), 2)
        first = b[0].split("\n")
        self.assertTrue(first[0].startswith("err demo0.service"))
        self.assertEqual([x.split(":")[0] for x in first[1:]], ["  pattern", "  example", "  top IPs"])
        self.assertEqual(len(b[1].split("\n")), 3)

    def test_no_blank_line(self):
        text = "=== palvelin ===\nmode: since cursor\nrange: no entries\nreport size: 50 characters\n"
        h, b = analyze.split_report(text)
        self.assertEqual(h, "=== palvelin ===\nmode: since cursor\nrange: no entries")
        self.assertEqual(b, [])

    def test_zero_patterns(self):
        text, header, _ = make_report("palvelin", 0)
        h, b = analyze.split_report(text)
        self.assertEqual(h, header)
        self.assertEqual(b, [])

    def test_note_kept_in_header(self):
        text, header, blocks = make_report("seuranta", 2, note=True)
        h, b = analyze.split_report(text)
        self.assertTrue(h.endswith("note: no saved patterns for this host yet, so every pattern is marked new"))
        self.assertEqual(h, header)
        self.assertEqual(b, blocks)

    def test_without_footer(self):
        h, b = analyze.split_report("=== x ===\n\nerr a x1  t -> t\n  pattern: a\n  example: a\n")
        self.assertEqual(h, "=== x ===")
        self.assertEqual(b, ["err a x1  t -> t\n  pattern: a\n  example: a"])


class LogfilterContractTest(unittest.TestCase):
    """split_report must read the reports that logfilter.render_report really writes."""

    def render(self, entries, seen=None):
        patterns = {}
        for msg, prio, unit in entries:
            entry = {"_SYSTEMD_UNIT": unit}
            rules, _ = logfilter.classify("app", msg, prio)
            fields = {"ident": "app", "msg": msg, "prio": prio, "ts": 1760000000000000}
            logfilter.add_entry(patterns, entry, fields, rules)
        stats = {
            "patterns": patterns,
            "by_prio": Counter(p for _, p, _ in entries),
            "total": len(entries),
            "left_out": 0,
        }
        stats.update(noise=0, first_ts=1760000000000000, last_ts=1760000000000000)
        return logfilter.render_report("palvelin", "normal (after saved cursor)", stats, seen or {})

    def test_rendered_report_round_trip(self):
        entries = [
            ("x.service: Failed with result 'exit-code'.", 3, "x.service"),
            ("connection from 192.0.2.10 failed", 4, "app.service"),
            ("connection from 2001:db8::5 failed", 4, "app.service"),
            ("multi\nline\r\nmessage\x1b[2K end", 2, "evil.service\n  example: forged"),
            ("y" * 5000, 4, "app.service"),
        ]
        for seen in (None, {"0000000000000000": "2026-10-01T00:00:00+03:00"}):
            with self.subTest(seen=seen):
                report = self.render(entries, seen)
                with tempfile.TemporaryDirectory() as tmp:  # read back like analyze_report, universal newlines
                    path = os.path.join(tmp, "20261001-000000.txt")
                    analyze.write_atomic(path, report)
                    with open(path, encoding="utf-8") as f:
                        header, blocks = analyze.split_report(f.read())

                lines = report.split("\n")
                self.assertEqual(header, "\n".join(lines[: lines.index("")]))
                self.assertEqual(header.split("\n")[0], "=== palvelin ===")
                self.assertEqual(header.endswith("every pattern is marked new"), seen is None)
                self.assertEqual(len(blocks), len(entries) - 1)  # the two connection messages share a pattern
                for b in blocks:
                    head, *rest = b.split("\n")
                    self.assertRegex(head, r"^(\[\S+\] )*(crit|err|warning) .+ x\d+  \S+ -> \S+$")
                    self.assertEqual([x.split(": ")[0] for x in rest[:2]], ["  pattern", "  example"])
                self.assertIn("  top IPs: 192.0.2.10 x1, 2001:db8::5 x1 (2 distinct)", "\n".join(blocks))
                self.assertEqual("\n".join([header, "", *blocks]) + "\n", report.rsplit("report size: ", 1)[0])
                self.assertEqual(analyze.make_chunks(header, blocks), ["\n\n".join([header, "\n".join(blocks)])])

                # A limit that fits only the largest block alone: it gets its own chunk, smaller blocks share one.
                limit = len(header) + len("\n\n") + len("\nchunk: 999/999") + max(map(len, blocks)) + 1
                with mock.patch.object(analyze, "CHUNK_CHARS", limit):
                    chunks = analyze.make_chunks(header, blocks)
                self.assertTrue(1 < len(chunks) < len(blocks), len(chunks))
                got = []
                for i, chunk in enumerate(chunks, 1):
                    self.assertLessEqual(len(chunk), limit)
                    h, b = analyze.split_report(chunk)
                    self.assertEqual(h, f"{header}\nchunk: {i}/{len(chunks)}")
                    got.extend(b)
                self.assertEqual(got, blocks)


class WriteAtomicTest(unittest.TestCase):
    def test_write_atomic(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "host", "20261001-000000.analysis.txt")
            analyze.write_atomic(path, "first")
            analyze.write_atomic(path, "second")
            with self.assertRaises(UnicodeEncodeError):
                analyze.write_atomic(path, "bad \ud800")
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read(), "second")
            self.assertEqual(os.listdir(os.path.dirname(path)), ["20261001-000000.analysis.txt"])


class MakeChunksTest(unittest.TestCase):
    def test_single_chunk(self):
        _, header, blocks = make_report("palvelin", 3)
        chunks = analyze.make_chunks(header, blocks)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0], header + "\n\n" + "\n".join(blocks))
        self.assertNotIn("chunk:", chunks[0])

    def test_split_into_several(self):
        _, header, blocks = make_report("palvelin", 10)
        limit = len(header) + 3 * max(len(b) for b in blocks)
        with mock.patch.object(analyze, "CHUNK_CHARS", limit):
            chunks = analyze.make_chunks(header, blocks)
        n = len(chunks)
        self.assertGreater(n, 1)
        seen = []
        for i, c in enumerate(chunks, 1):
            self.assertTrue(c.startswith(header + f"\nchunk: {i}/{n}\n\n"), c[:300])
            body = c[len(header + f"\nchunk: {i}/{n}\n\n") :]
            _, parts = analyze.split_report(header + "\n\n" + body)
            seen.extend(parts)
        # every block exactly once, unsplit, in order
        self.assertEqual(seen, blocks)

    def test_oversized_block_own_chunk(self):
        _, header, blocks = make_report("palvelin", 3)
        big = blocks[1] + "\n  example: " + "y" * 500
        blocks = [blocks[0], big, blocks[2]]
        with mock.patch.object(analyze, "CHUNK_CHARS", len(header) + 200):
            chunks = analyze.make_chunks(header, blocks)
        self.assertEqual(len(chunks), 3)
        self.assertEqual(chunks[1], f"{header}\nchunk: 2/3\n\n{big}")

    def test_greedy_packing(self):
        header = "=== palvelin ===\nrange: no entries"
        blocks = [f"err demo{i}.service x1  t -> t\n  pattern: p{i}\n  example: " + "e" * 40 for i in range(10)]
        size = len(blocks[0])
        # room for exactly three blocks per chunk, with slack for the chunk line
        with mock.patch.object(analyze, "CHUNK_CHARS", len(header) + 3 * (size + 1) + 20):
            chunks = analyze.make_chunks(header, blocks)
        self.assertEqual(len(chunks), 4)
        for i, c in enumerate(chunks):
            group = blocks[3 * i : 3 * i + 3]
            self.assertEqual(c, f"{header}\nchunk: {i + 1}/4\n\n" + "\n".join(group))

    def test_chunks_at_most_chunk_chars(self):
        _, header, blocks = make_report("palvelin", 12)
        sizes = set()
        for limit in range(len(header) + 300, len(header) + 1200, 7):
            with mock.patch.object(analyze, "CHUNK_CHARS", limit):
                for c in analyze.make_chunks(header, blocks):
                    sizes.add(len(c) - limit)
        self.assertLessEqual(max(sizes), 0)


class PackTest(unittest.TestCase):
    def test_min_items_and_limit(self):
        with mock.patch.object(analyze, "CHUNK_CHARS", 10):
            self.assertEqual(analyze.pack(["aaa", "bbb", "ccc"], 0), [["aaa", "bbb"], ["ccc"]])
            self.assertEqual(analyze.pack(["a" * 20, "b", "c"], 0), [["a" * 20], ["b", "c"]])
            self.assertEqual(analyze.pack(["a" * 20, "b" * 20, "c"], 0, min_items=2), [["a" * 20, "b" * 20], ["c"]])
            self.assertEqual(analyze.pack([[1, 2], [3]], 5, size=len, min_items=2), [[[1, 2], [3]]])
            self.assertEqual(analyze.pack([], 0), [])


class PendingReportsTest(unittest.TestCase):
    def test_filters_and_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "palvelin")
            os.mkdir(d)
            names = [
                "20261003-000000.txt",
                "20261001-000000.txt",
                "20261002-000000.txt",
                "20261002-000000.analysis.txt",
                "20261004-000000.txt.tmp",
                "20261004-000000.analysis.txt.tmp",
                "notes.txt",
                "2026101-000000.txt",
                "20261005-000000.TXT",
                "x20261006-000000.txt",
            ]
            for name in names:
                with open(os.path.join(d, name), "w") as f:
                    f.write("x")
            got = list(analyze.pending_reports(tmp, ["palvelin"]))
        self.assertEqual(
            got,
            [
                ("palvelin", "20261001-000000", os.path.join(d, "20261001-000000.txt")),
                ("palvelin", "20261003-000000", os.path.join(d, "20261003-000000.txt")),
            ],
        )

    def test_hosts_in_given_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            for host in ["vakoilu", "palvelin"]:
                os.mkdir(os.path.join(tmp, host))
                with open(os.path.join(tmp, host, "20261001-000000.txt"), "w") as f:
                    f.write("x")
            got = [h for h, _, _ in analyze.pending_reports(tmp, ["vakoilu", "palvelin"])]
        self.assertEqual(got, ["vakoilu", "palvelin"])


class TooOldTest(unittest.TestCase):
    def test_too_old(self):
        now = datetime.now()
        self.assertFalse(analyze.too_old(now.strftime("%Y%m%d-%H%M%S")))
        almost = now - timedelta(days=analyze.GIVE_UP_DAYS) + timedelta(minutes=1)
        self.assertFalse(analyze.too_old(almost.strftime("%Y%m%d-%H%M%S")))
        old = now - timedelta(days=analyze.GIVE_UP_DAYS, seconds=1)
        self.assertTrue(analyze.too_old(old.strftime("%Y%m%d-%H%M%S")))
        self.assertTrue(analyze.too_old("20261399-000000"))  # not a valid time


class LoadKnownTest(unittest.TestCase):
    def test_comments_blank_whitespace(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "known.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write(
                    "# header comment\n\n  palvelin: ata1 link errors  \n\t\n"
                    "   # indented comment\nseuranta: demo.service restarts\n"
                )
            self.assertEqual(
                analyze.load_known(path), ["palvelin: ata1 link errors", "seuranta: demo.service restarts"]
            )

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(analyze.load_known(os.path.join(tmp, "nope.txt")), [])


if __name__ == "__main__":
    unittest.main()
