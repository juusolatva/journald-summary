"""RULES and NOISE: every entry has a synthetic sample that it matches."""

import os
import re
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


import logfilter


class RulesTest(unittest.TestCase):
    SAMPLES = types.MappingProxyType(
        {
            "unit_failed": "app.service: Failed with result 'exit-code'.",
            "oom": "Out of memory: Killed process 1234 (worker)",
            "disk_full": "write failed: No space left on device",
            "io_error": "blk_update_request: I/O error, dev sdz, sector 2048",
            "fs_readonly": "EXT4-fs (sdz1): Remounting filesystem read-only",
            "kernel_crash": "Kernel panic - not syncing: Fatal exception",
            "crash": "worker[1234]: segfault at 0 ip 00005 sp 00007 error 4",
            "hardware": "mce: [Hardware Error]: Machine check events logged",
            "undervoltage": "hwmon hwmon1: Undervoltage detected!",
            "thermal": "CPU0: Core temperature above threshold, cpu clock throttled",
        }
    )

    def matched(self, msg, ident="app"):
        return {name for name, i, rx in logfilter.RULES_RX if (i is None or i == ident) and rx.search(msg)}

    def test_every_rule_has_a_sample(self):
        self.assertEqual({r[0] for r in logfilter.RULES}, set(self.SAMPLES))

    def test_rules_match(self):
        for name, msg in self.SAMPLES.items():
            with self.subTest(rule=name):
                self.assertIn(name, self.matched(msg))

    def test_extra_rule_variants(self):
        self.assertIn("oom", self.matched("worker invoked oom-killer: gfp_mask=0x140cca"))
        self.assertIn("io_error", self.matched("BTRFS critical (device sdz1): corrupt leaf"))
        self.assertIn("crash", self.matched("Process 1 (x) of user 0 dumped core."))
        self.assertIn("kernel_crash", self.matched("Call Trace:"))
        self.assertIn("unit_failed", self.matched("Unit app.service entered failed state."))
        self.assertIn("hardware", self.matched("EDAC MC0: 1 CE memory read error"))

    def test_two_part_rules_match_like_dot_star(self):
        # fs_readonly and the EDAC part of hardware are written to search in linear time; they must still
        # match exactly where the plain A.*B form does
        plain = {
            "fs_readonly": re.compile(r"(?i)remount.*read-only"),
            "hardware": re.compile(r"(?i)hardware error|machine check events|\bEDAC\b.*\berror"),
        }
        samples = (
            "EXT4-fs (sdz1): Remounting filesystem read-only",
            "remount x remount y READ-ONLY",
            "remountread-only",
            "remount\nread-only",
            "read-only remount",
            "first line\nremount x\nremount y read-only",
            "EDAC MC0: 1 CE memory read error",
            "EDAC EDAC x errors",
            "EDAC\nerror",
            "EDACx error",
            "EDAC terror",
            "error EDAC",
            "first line\nEDAC x\nsecond EDAC MC1: UE error",
        )
        rules = {name: rx for name, _, rx in logfilter.RULES_RX}
        for name, ref in plain.items():
            for msg in samples:
                with self.subTest(rule=name, msg=msg):
                    self.assertEqual(bool(rules[name].search(msg)), bool(ref.search(msg)))

    def test_plain_message_matches_no_rule(self):
        self.assertEqual(self.matched("Started Daily Cleanup."), set())

    def test_always_include(self):
        msg = "Startup finished in 3.1s (firmware) + 2.0s (loader) + 1.5s (kernel) + 4s (userspace) = 10s."
        self.assertTrue(logfilter.match_any(logfilter.ALWAYS_RX, "systemd", msg))
        self.assertFalse(logfilter.match_any(logfilter.ALWAYS_RX, "systemd", "Startup finished in 1s (userspace)"))


class NoiseTest(unittest.TestCase):
    DROPPED = (
        (None, "s6-rc: info: service legacy-cont-init: starting"),
        ("firewalld", "WARNING: COMMAND_FAILED: '/usr/sbin/iptables -w10 -t nat -D DOCKER -i x' failed"),
        ("firewalld", "WARNING: COMMAND_FAILED: '/usr/sbin/ip6tables -w10 -t nat -D OUTPUT' failed: no chain"),
        ("firewalld", "ERROR: NAME_CONFLICT: new_policy_object(): 'docker-forwarding'"),
        ("sudo", "pam_unix(sudo:auth): conversation failed"),
        ("sudo", "pam_unix(sudo-i:auth): auth could not identify password for [someone]"),
        ("x", "\x01garbled ident\npam_unix(sudo:auth): conversation failed"),
        ("sshd", "error: mm_reap: preauth child terminated by signal 15"),
        ("app", ""),
        ("app", "  \n "),
        ("kernel", "[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1 DST=198.51.100.1 PROTO=TCP"),
        ("kernel", " ? do_syscall_64+0x5d/0x90"),
        ("kernel", " __schedule+0x3c1/0x1430"),
        ("kernel", " <TASK>"),
        ("kernel", " </TASK>"),
        ("kernel", "RIP: 0010:some_func+0x12/0x30 [mod]"),
        ("kernel", "RSP: 0018:ffffb00000000000 EFLAGS: 00010246"),
        ("kernel", "RAX: 0000000000000000 RBX: 0000000000000001 RCX: 0000000000000002"),
        ("kernel", "RDX: 0000000000000000 RSI: 0000000000000000 RDI: 0000000000000000"),
        ("kernel", "RBP: 0000000000000000 R08: 0000000000000000 R09: 0000000000000000"),
        ("kernel", "R10: 0000000000000000 R11: 0000000000000000 R12: 0000000000000000"),
        ("kernel", "R13: 0000000000000000 R14: 0000000000000000 R15: 0000000000000000"),
        ("kernel", "CR2: 0000000000000000 CR3: 0000000000001000 CR4: 0000000000350ef0"),
        ("kernel", "PKRU: 55555554"),
        ("kernel", "Code: 48 89 e5 41 57 41 56 <0f> 0b 90"),
        ("kernel", "CPU: 3 UID: 0 PID: 1234 Comm: worker Tainted: G O 6.0.0 #1"),
        ("kernel", "CPU: 3 PID: 1234 Comm: worker Not tainted 6.0.0 #1"),
        ("kernel", "Hardware name: Example Vendor Board/Board, BIOS 1.0 01/01/2024"),
        ("kernel", "examplemod: loading out-of-tree module taints kernel."),
        ("kernel", "examplemod: module license 'Proprietary' taints kernel."),
        ("kernel", "examplemod: module uses symbols from proprietary module othermod, inheriting taint."),
        ("kernel", "Disabling lock debugging due to kernel taint"),
        ("kernel", "NVRM: loading NVIDIA UNIX x86_64 Kernel Module  999.99  Synthetic"),
        (
            "kernel",
            "ACPI BIOS Error (bug): Could not resolve symbol [\\_SB.PCI0.XYZ], AE_NOT_FOUND (20240101/dswload2-162)",
        ),
        (
            "kernel",
            "ACPI Error: Aborting method \\_SB.PCI0.XYZ due to previous error (AE_NOT_FOUND) (20240101/psparse-529)",
        ),
        ("kernel", "ACPI Warning: SystemIO range 0x0B00-0x0B08 conflicts with OpRegion 0x0B00-0x0B0F (\\GSA1.SMBI)"),
        ("kernel", "MDS CPU bug present. See https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/mds.html"),
        ("kernel", "ENERGY_PERF_BIAS: Set to 'normal', was 'performance'"),
        ("kernel", "amd_pstate: the _CPC object is not present in SBIOS or ACPI disabled"),
        ("kernel", "example-dev 1-0001: supply vcc not found, using dummy regulator"),
        ("kernel", "ata1.00: supports DRM functions and may not be fully accessible"),
        ("kernel", "ata2.00: LPM support broken, forcing max_power"),
        ("kernel", "NOTICE: Automounting of tracing to debugfs is deprecated and will be removed in 2030"),
        ("kernel", "asus_wmi: failed to register LPS0 sleep handler in asus-wmi"),
        ("kernel", "device-mapper: core: CONFIG_IMA_DISABLE_HTABLE is disabled. Duplicate IMA measurements."),
        ("kernel", "kauditd_printk_skb: 12 callbacks suppressed"),
        ("systemd", "lm_sensors.service: Referenced but unset environment variable evaluates to an empty string: X"),
        ("systemd-oomd", "No swap; memory pressure usage will be degraded"),
        (
            "systemd-networkd",
            "eth0: Found matching .network file, based on potentially unpredictable interface name: /x",
        ),
        ("irqbalance", "Cannot change IRQ 42 affinity: Permission denied"),
        ("irqbalance", "IRQ 42 affinity is now unmanaged"),
        ("kernel", "Mem-Info:"),
        ("kernel", "Node 0 DMA free:1024kB"),
        ("app", "/package/admin/s6-overlay/libexec/preinit: info: container starting"),
        ("app", '{"level":"info","msg":"synthetic"}'),
    )

    KEPT = (
        ("kernel", "sd 0:0:0:0: Power-on or device reset occurred"),
        (
            "systemd-journald",
            ("File /var/log/journal/x/system.journal corrupted or uncleanly shut down, renaming and replacing."),
        ),
        ("kernel", "ACPI Error: something else"),
        ("kernel", "ACPI Error: Aborting method \\_SB.X due to previous error (AE_AML_OPERAND_TYPE)"),
        ("(udev-worker)", "sdz: Process '/usr/lib/udev/hdparm' failed with exit code 5."),
        ("hdparm", "/dev/sdz: HDIO_DRIVE_CMD failed: Input/output error"),
        ("kernel", "ata1.00: failed command: READ FPDMA QUEUED"),
        ("kernel", "CPU: 3 temperature high"),
        ("kernel", "examplemod: tainting kernel"),
        ("app", '{"level":"error","msg":"synthetic"}'),
        ("app", "Started Daily Cleanup."),
    )

    # kernel-scoped NOISE entries must not drop the same text from other identifiers
    KERNEL_ONLY = (
        "[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1",
        "RIP: 0010:x+0x1/0x2",
        "Code: 48 89",
        "Hardware name: Example",
        "kauditd_printk_skb: 1 callbacks suppressed",
        "ENERGY_PERF_BIAS: Set to 'normal'",
    )

    def test_every_noise_entry_has_a_sample(self):
        for i, (ident, rx) in enumerate(logfilter.NOISE_RX):
            with self.subTest(noise=rx.pattern):
                self.assertTrue(
                    any((ident is None or ident == (d or "anything")) and rx.search(m) for d, m in self.DROPPED),
                    f"NOISE[{i}] has no sample",
                )

    def test_noise_drops(self):
        for ident, msg in self.DROPPED:
            with self.subTest(msg=msg):
                self.assertTrue(logfilter.match_any(logfilter.NOISE_RX, ident or "anything", msg))

    def test_noise_keeps(self):
        for ident, msg in self.KEPT:
            with self.subTest(msg=msg):
                self.assertFalse(logfilter.match_any(logfilter.NOISE_RX, ident, msg))

    def test_kernel_noise_scoped_to_kernel_ident(self):
        for msg in self.KERNEL_ONLY:
            with self.subTest(msg=msg):
                self.assertTrue(logfilter.match_any(logfilter.NOISE_RX, "kernel", msg))
                self.assertFalse(logfilter.match_any(logfilter.NOISE_RX, "myapp", msg))


if __name__ == "__main__":
    unittest.main()
