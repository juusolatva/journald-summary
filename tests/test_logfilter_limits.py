"""Limits on patterns and their data, so that a flood of messages cannot make a report grow without bound."""

import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logfilter_support import BASE_TS, E2EBase, entry, kernel

import analyze
import logfilter


def word(n):
    """A different word of letters for each n, which normalize() leaves as it is."""
    return "".join(chr(ord("a") + int(d)) for d in str(n))


def flood(count, start=1, **fields):
    return [entry(start + i, f"flood {word(i)}", **fields) for i in range(count)]


def read(entries, seen=()):
    """Stats of the entries, read the way read_journal() does, up to its last trim."""
    stats = logfilter.read_journal([sys.executable, "-c", ""], {})
    for e in entries:
        logfilter.read_entry(stats, json.dumps(e), seen)
    return stats


def templates(stats):
    return [p["template"] for p in stats["patterns"].values()]


class PatternLimitTest(E2EBase):
    def test_flood_is_cut_and_reported(self):
        extra = 25
        victims = [
            kernel(5001, "sda: critical medium error", prio=3),
            entry(5002, "fan speed low", unit="fan.service"),
        ]
        self.set_entries(flood(logfilter.MAX_PATTERNS + extra, prio=2) + victims)
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertEqual(len(self.pattern_lines(res.stdout)), logfilter.MAX_PATTERNS)
        self.assertIn("sda: critical medium error", res.stdout)
        self.assertIn("fan speed low", res.stdout)  # less severe than every message of the flood
        limit = logfilter.MAX_PATTERNS
        self.assertIn(f"selected: {limit} entries in {limit} patterns (1 with rule matches, {limit} new)", res.stdout)
        note = f"note: {extra + 2} more selected entries left out (limit of {limit} patterns)"
        header, _ = analyze.split_report(res.stdout)
        self.assertIn(note, header.splitlines())
        # The run counts as done, so the same flood is not read again; what was not shown stays new.
        self.assertEqual(self.read_state("cursor"), "s=synthetic;i=138a")
        self.assertEqual(len(json.loads(self.read_state("seen.json"))), limit)

    def test_no_note_at_the_limit(self):
        self.set_entries(flood(logfilter.MAX_PATTERNS))
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertEqual(len(self.pattern_lines(res.stdout)), logfilter.MAX_PATTERNS)
        self.assertNotIn("left out", res.stdout)

    def test_new_patterns_are_kept_before_seen_ones(self):
        with mock.patch.object(logfilter, "MAX_PATTERNS", 2):
            stats = read(flood(4))
            logfilter.trim_patterns(stats, list(stats["patterns"])[:-1])
        self.assertEqual(templates(stats), ["flood d", "flood a"])
        self.assertEqual(stats["left_out"], 2)

    def test_new_warnings_survive_a_trim_while_reading(self):
        limit = logfilter.MAX_PATTERNS
        old = flood(limit, prio=3)
        self.set_entries(old)
        self.assertOk(self.run_lf("palvelin"))
        new = [entry(limit + i, f"fresh {word(i)}", prio=4) for i in range(1, 3 * limit + 1)]
        self.set_entries([*old, *[{**e, "__CURSOR": f"again-{i}"} for i, e in enumerate(old)], *new])
        res = self.run_lf("palvelin")
        self.assertOk(res)
        self.assertIn(f"entries read: {4 * limit} ", res.stdout)
        self.assertEqual(res.stdout.count("  pattern: fresh "), limit)
        self.assertNotIn("  pattern: flood ", res.stdout)

    def test_memory_is_bounded_while_reading(self):
        with mock.patch.object(logfilter, "MAX_PATTERNS", 5):
            stats = logfilter.read_journal([sys.executable, "-c", ""], {})
            for n, e in enumerate([entry(1, "disk slow", unit="disk.service"), *flood(200, start=2)], 1):
                logfilter.read_entry(stats, json.dumps(e), {})
                self.assertLess(len(stats["patterns"]), 20)
                self.assertEqual(stats["left_out"] + sum(p["count"] for p in stats["patterns"].values()), n)
        self.assertIn("disk slow", templates(stats))

    def test_largest_report_needs_a_bounded_number_of_chunks(self):
        ips = " ".join(f"2001:db8:1111:2222:3333:4444:5555:{n:x}" for n in range(0x1000, 0x1005))
        rules = "I/O error, Out of memory, segfault at, Oops:, Failed with result, No space left on device"
        msgs = [f"{word(i)} {rules} {ips} " + "x" * 5000 for i in range(logfilter.MAX_PATTERNS + 10)]
        stats = read([entry(i, m, unit=None, ident="s" * 600) for i, m in enumerate(msgs)])
        logfilter.trim_patterns(stats, {})
        header, blocks = analyze.split_report(logfilter.render_report("palvelin", "normal", stats, {}))
        self.assertEqual(len(blocks), logfilter.MAX_PATTERNS)
        self.assertLess(max(map(len, blocks)), 2000)
        self.assertLessEqual(len(analyze.make_chunks(header, blocks)), logfilter.MAX_PATTERNS / 4)


class PatternDataLimitTest(unittest.TestCase):
    def add(self, msg, unit="app.service", patterns=None):
        patterns = {} if patterns is None else patterns
        fields = {"ident": "app", "msg": msg, "prio": 4, "ts": BASE_TS}
        logfilter.add_entry(patterns, {"_SYSTEMD_UNIT": unit}, fields, [])
        return patterns

    def test_large_fields_are_not_kept(self):
        [p] = self.add("\n\x1b" * 50_000, unit="u" * 50_000).values()
        self.assertLessEqual(max(len(p["template"]), len(p["example"])), logfilter.TEXT_LIMIT + 1)
        self.assertLessEqual(len(p["source"]), logfilter.SOURCE_LIMIT + 1)

    def test_cut_fields_are_shown_like_full_ones(self):
        for msg in ("x" * 399, "x" * 400, "x" * 401, "\n" * 401, "x" * 399 + "\n\x1b" * 9, "\x1b" * 5000):
            with self.subTest(msg=msg[-10:], length=len(msg)):
                [p] = self.add(msg, unit=msg).values()
                self.assertEqual(logfilter.one_line(p["example"]), logfilter.one_line(msg))
                self.assertEqual(logfilter.one_line(p["template"]), logfilter.one_line(msg))
                self.assertEqual(
                    logfilter.clip(p["source"], logfilter.SOURCE_LIMIT), logfilter.clip(msg, logfilter.SOURCE_LIMIT)
                )

    def test_messages_that_differ_after_the_cut_stay_separate(self):
        patterns = self.add("x" * 1000 + " a")
        self.add("x" * 1000 + " b", patterns=patterns)
        self.assertEqual(len(patterns), 2)

    def test_ip_addresses_are_limited(self):
        patterns = {}
        with mock.patch.object(logfilter, "MAX_PATTERN_IPS", 3):
            for n in (1, 2, 3, 4, 5, 1):
                self.add(f"refused 192.0.2.{n}", patterns=patterns)
            [(key, p)] = patterns.items()
            self.assertEqual(p["ips"], {"192.0.2.1": 2, "192.0.2.2": 1, "192.0.2.3": 1})
            self.assertEqual(p["count"], 6)
            self.assertIn("(3+ distinct)", logfilter.pattern_lines(key, p, set())[-1])


if __name__ == "__main__":
    unittest.main()
