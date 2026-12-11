"""Shared helpers for the pdfguard / docxguard subprocess-level tests.

Everything the tests write goes into a tempfile-managed directory, never
into the repo. The tools under test are always run as subprocesses so the
tests exercise real exit codes and stderr.
"""

import atexit
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PDFGUARD = os.path.join(REPO, "pdfguard.py")
DOCXGUARD = os.path.join(REPO, "docxguard.py")
MAKE_PDFS = os.path.join(REPO, "make_test_pdfs.py")
MAKE_DOCX = os.path.join(REPO, "make_test_docx.py")

# Fixture files the generator scripts produce.
PDF_FIXTURES = ("evil_flat.pdf", "evil_objstm.pdf")
DOCX_FIXTURES = ("evil.docx",)


def run(tool, *args):
    """Run a tool script as a subprocess; return CompletedProcess (text)."""
    return subprocess.run(
        [sys.executable, tool] + list(args),
        capture_output=True, text=True, errors="replace",
    )


_fixture_dir = None


def _cleanup_fixture_dir():
    global _fixture_dir
    if _fixture_dir is not None:
        shutil.rmtree(_fixture_dir, ignore_errors=True)
        _fixture_dir = None


def fixtures():
    """Generate the evil fixtures once per test run into a temp dir.

    Returns a dict {filename: absolute path}. The directory is created
    lazily on first use and removed at process exit.
    """
    global _fixture_dir
    if _fixture_dir is None:
        _fixture_dir = tempfile.mkdtemp(prefix="pdfguard-tests-fixtures.")
        for script in (MAKE_PDFS, MAKE_DOCX):
            proc = run(script, _fixture_dir)
            if proc.returncode != 0:
                raise RuntimeError(
                    "fixture generator failed: %s\n%s" % (script, proc.stderr))
        atexit.register(_cleanup_fixture_dir)
    out = {}
    for name in PDF_FIXTURES + DOCX_FIXTURES:
        out[name] = os.path.join(_fixture_dir, name)
    return out
