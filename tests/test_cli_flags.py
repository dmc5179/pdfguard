"""CLI-flag tests for pdfguard.py and docxguard.py (scan/clean happy paths).

Expected exit codes for --fail-on are derived at test time from the
fixture's actual finding severities (read via `scan --json`), never from
hardcoded counts.
"""

import functools
import json
import os
import shutil
import tempfile
import unittest

from tests import helpers

PDFGUARD = helpers.PDFGUARD
DOCXGUARD = helpers.DOCXGUARD

# Severity ladder, worst first. --fail-on LEVEL trips (exit 2) when any
# finding's severity is at or above LEVEL's threshold, per each tool's
# epilog ("2 = findings at or above the --fail-on level",
# pdfguard.py:663-664 and docxguard.py:705-706) and FAIL_LEVELS
# (pdfguard.py:605-611, docxguard.py:626-632).
SEVERITY_ORDER = {"INFO": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
FAIL_ON_THRESHOLDS = {"any": 0, "medium": 1, "high": 2, "critical": 3,
                      "never": 99}


@functools.lru_cache(maxsize=None)
def scan_json(tool, fixture):
    """Run `scan --json` once per (tool, fixture); return parsed dict."""
    proc = helpers.run(tool, "scan", fixture, "--json")
    assert proc.returncode in (0, 2), proc.stderr
    return json.loads(proc.stdout), proc.returncode


def clean_quietly(tc, tool, fixture, suffix):
    """Clean a fixture into a scratch dir; return (proc, output path)."""
    d = tempfile.mkdtemp(prefix="clean-flag-test.")
    tc.addCleanup(shutil.rmtree, d, ignore_errors=True)
    out = os.path.join(d, "out" + suffix)
    proc = helpers.run(tool, "clean", fixture, "-o", out, "--json", "-q")
    return proc, out


class CliFlagMixin:
    """Shared assertions, parameterized per tool by the concrete classes."""

    def _fixture(self):
        raise NotImplementedError

    def _suffix(self):
        raise NotImplementedError

    # -- --version ----------------------------------------------------------

    def test_version(self):
        proc = helpers.run(self.TOOL, "--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.strip().startswith(self.TOOL_NAME + " 1.0"),
                        repr(proc.stdout))

    # -- scan --fail-on across the full ladder ------------------------------

    def test_fail_on_every_level_follows_finding_severities(self):
        doc, _ = scan_json(self.TOOL, self._fixture())
        severities = [f["severity"] for f in doc["findings"]]
        self.assertTrue(severities, "fixture must produce findings")
        for level in ("critical", "high", "medium", "any", "never"):
            with self.subTest(fail_on=level):
                proc = helpers.run(self.TOOL, "scan", self._fixture(),
                                   "--fail-on", level)
                thresh = FAIL_ON_THRESHOLDS[level]
                expected = 2 if any(SEVERITY_ORDER[s] >= thresh
                                    for s in severities) else 0
                self.assertEqual(
                    proc.returncode, expected,
                    "--fail-on %s: expected %d, got %d\nstderr: %s"
                    % (level, expected, proc.returncode, proc.stderr))

    def test_fail_on_never_is_zero_on_evil_fixture(self):
        proc = helpers.run(self.TOOL, "scan", self._fixture(),
                           "--fail-on", "never")
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_fail_on_any_is_two_on_evil_fixture(self):
        proc = helpers.run(self.TOOL, "scan", self._fixture(),
                           "--fail-on", "any")
        self.assertEqual(proc.returncode, 2, proc.stderr)

    # -- JSON output shapes --------------------------------------------------

    def test_scan_json_parses_and_has_verdict_and_findings(self):
        proc = helpers.run(self.TOOL, "scan", self._fixture(), "--json")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertIn("verdict", doc)
        self.assertIn("findings", doc)
        self.assertIsInstance(doc["findings"], list)

    def test_clean_json_quiet_verdict_after_is_clean(self):
        proc, out = clean_quietly(self, self.TOOL, self._fixture(),
                                  self._suffix())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertIn("verdict_before", doc)
        self.assertIn("verdict_after", doc)
        self.assertEqual(doc["verdict_after"], "CLEAN")
        self.assertTrue(os.path.exists(out))

    def test_clean_quiet_prints_nothing_to_stdout(self):
        d = tempfile.mkdtemp(prefix="quiet-test.")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        out = os.path.join(d, "out" + self._suffix())
        proc = helpers.run(self.TOOL, "clean", self._fixture(), "-o", out, "-q")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "", "clean -q must be silent on stdout")
        self.assertTrue(os.path.exists(out))


class PdfguardCliFlagTests(CliFlagMixin, unittest.TestCase):
    TOOL = PDFGUARD
    TOOL_NAME = "pdfguard"

    def _fixture(self):
        return helpers.fixtures()["evil_flat.pdf"]

    def _suffix(self):
        return ".pdf"


class DocxguardCliFlagTests(CliFlagMixin, unittest.TestCase):
    TOOL = DOCXGUARD
    TOOL_NAME = "docxguard"

    def _fixture(self):
        return helpers.fixtures()["evil.docx"]

    def _suffix(self):
        return ".docx"


if __name__ == "__main__":
    unittest.main()
