"""CLI smoke tests: real subprocess runs of ``python3 -m subnet_forge``."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_cli(*argv):
    return subprocess.run(
        [sys.executable, "-m", "subnet_forge", *argv],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )


class TestCli(unittest.TestCase):
    def test_info_text(self):
        proc = run_cli("info", "192.168.1.0/24")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("192.168.1.255", proc.stdout)
        self.assertIn("254", proc.stdout)

    def test_info_json(self):
        proc = run_cli("info", "10.0.0.0/31", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["usable_hosts"], 2)
        self.assertEqual(data["classification"], "private")

    def test_split(self):
        proc = run_cli("split", "192.168.1.0/24", "--count", "4")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("192.168.1.192/26", proc.stdout)

    def test_vlsm_json(self):
        proc = run_cli("vlsm", "192.168.1.0/24", "lan:50", "wan:2", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["allocations"][0]["cidr"], "192.168.1.0/26")
        self.assertEqual(data["allocations"][1]["cidr"], "192.168.1.64/30")
        self.assertIn("unused_addresses", data)

    def test_summarize(self):
        proc = run_cli("summarize", "192.168.0.0/24", "192.168.1.0/24")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("192.168.0.0/23", proc.stdout)

    def test_check(self):
        proc = run_cli("check", "10.0.0.0/16", "10.0.5.0/24", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["overlap"])
        self.assertTrue(data["first_contains_second"])
        self.assertFalse(data["adjacent"])

    def test_invalid_input_exits_nonzero_with_stderr(self):
        proc = run_cli("info", "999.168.1.0/24")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("error:", proc.stderr)

    def test_vlsm_that_does_not_fit_exits_nonzero(self):
        proc = run_cli("vlsm", "192.168.1.0/24", "huge:1000")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("error:", proc.stderr)

    def test_help_exits_zero(self):
        proc = run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("vlsm", proc.stdout)


if __name__ == "__main__":
    unittest.main()
