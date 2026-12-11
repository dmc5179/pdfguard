"""Error-path tests for pdfguard.py and docxguard.py.

Every error case asserts:
  * exit code 1 (the tools' EXIT_ERROR),
  * a non-empty stderr containing the meaningful phrase from the source,
  * the string "Traceback" is NOT in stderr (errors are handled, not raised).

Corrupt and truncated PDFs used to scan CLEAN; they are now errors (see
tests/test_evasion.py for partially damaged files, which scan as parse-error).
"""

import os
import shutil
import subprocess
import tempfile
import unittest

from tests import helpers

PDFGUARD = helpers.PDFGUARD
DOCXGUARD = helpers.DOCXGUARD

# OLE2 compound-file magic (legacy .doc/.xls/.ppt).
OLE2_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")


def assert_tool_error(tc, proc, phrase):
    """Shared assertions for a documented, handled error exit."""
    tc.assertEqual(proc.returncode, 1,
                   "expected exit 1, got %d\nstderr: %s"
                   % (proc.returncode, proc.stderr))
    tc.assertTrue(proc.stderr.strip(), "expected a non-empty stderr message")
    tc.assertIn(phrase, proc.stderr)
    tc.assertNotIn("Traceback", proc.stderr)


class PdfguardErrorTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.fix = helpers.fixtures()
        cls.evil = cls.fix["evil_flat.pdf"]

    def _scratch(self):
        d = tempfile.mkdtemp(prefix="pdfguard-test.")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        return d

    def _write(self, name, data):
        d = self._scratch()
        p = os.path.join(d, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    # -- input errors ------------------------------------------------------

    def test_missing_input_file(self):
        p = os.path.join(self._scratch(), "nope.pdf")
        assert_tool_error(self, helpers.run(PDFGUARD, "scan", p),
                          "no such file")

    def test_input_is_directory(self):
        d = self._scratch()
        for cmd in (("scan", d), ("clean", d, "-o", os.path.join(d, "o.pdf"))):
            assert_tool_error(self, helpers.run(PDFGUARD, *cmd),
                              "is a directory, not a PDF")

    def test_empty_input(self):
        p = self._write("empty.pdf", b"")
        assert_tool_error(self, helpers.run(PDFGUARD, "scan", p), "is empty")

    def test_wrong_type_docx_given_to_pdfguard(self):
        assert_tool_error(
            self, helpers.run(PDFGUARD, "scan", self.fix["evil.docx"]),
            "does not look like a PDF")

    def test_corrupt_pdf_header_plus_garbage(self):
        # A %PDF header followed by garbage has no objects and no catalog:
        # pdfcore.Document.fatal is true and scan dies with "could not parse"
        # instead of reporting an empty document as CLEAN.
        p = self._write("corrupt.pdf", b"%PDF-1.7\n" + b"\x00garbage!" * 64)
        proc = helpers.run(PDFGUARD, "scan", p)
        assert_tool_error(self, proc, "could not parse")

    def test_truncated_pdf(self):
        # evil_flat.pdf cut to 250 bytes ends before its catalog is complete,
        # so there is no document to inspect: exit 1, not CLEAN.
        with open(self.evil, "rb") as fh:
            data = fh.read(250)
        p = self._write("truncated.pdf", data)
        proc = helpers.run(PDFGUARD, "scan", p)
        assert_tool_error(self, proc, "could not parse")

    # -- encrypted PDFs (pdftk fixture; skipped when pdftk is absent) ------

    @unittest.skipUnless(shutil.which("pdftk"), "pdftk is not installed")
    def test_scan_encrypted_pdf_reports_finding(self):
        # Documented behavior (pdfguard.py:238-239): scan *succeeds* and
        # reports a CRITICAL "encrypted" finding for the /Encrypt dict, so
        # with the default --fail-on high the exit code is 2, not 1.
        d = self._scratch()
        enc = os.path.join(d, "enc.pdf")
        subprocess.run(["pdftk", self.evil, "output", enc, "user_pw", "s3cret"],
                       capture_output=True, check=True)
        proc = helpers.run(PDFGUARD, "scan", enc, "--json")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        doc = __import__("json").loads(proc.stdout)
        self.assertTrue(doc["encrypted"])
        kinds = [f["kind"] for f in doc["findings"]]
        self.assertIn("encrypted", kinds)

    @unittest.skipUnless(shutil.which("pdftk"), "pdftk is not installed")
    def test_clean_encrypted_pdf_refused(self):
        # Documented behavior (pdfguard.py:733-736): clean refuses with
        # exit 1 and tells the operator to decrypt first.
        d = self._scratch()
        enc = os.path.join(d, "enc.pdf")
        subprocess.run(["pdftk", self.evil, "output", enc, "user_pw", "s3cret"],
                       capture_output=True, check=True)
        out = os.path.join(d, "enc.clean.pdf")
        proc = helpers.run(PDFGUARD, "clean", enc, "-o", out)
        assert_tool_error(self, proc, "encrypted")
        self.assertFalse(os.path.exists(out))

    # -- clean output-path errors ------------------------------------------

    def test_clean_output_equals_input(self):
        out = os.path.join(self._scratch(), "same.pdf")
        shutil.copy(self.evil, out)
        assert_tool_error(
            self,
            helpers.run(PDFGUARD, "clean", out, "-o", out),
            "refusing to overwrite the input file")

    def test_clean_output_dir_missing(self):
        out = os.path.join(self._scratch(), "no_such_dir", "out.pdf")
        assert_tool_error(
            self, helpers.run(PDFGUARD, "clean", self.evil, "-o", out),
            "output directory does not exist")

    def test_clean_existing_output_without_force(self):
        d = self._scratch()
        out = os.path.join(d, "out.pdf")
        with open(out, "wb") as fh:
            fh.write(b"OLD CONTENT")
        proc = helpers.run(PDFGUARD, "clean", self.evil, "-o", out)
        assert_tool_error(self, proc, "already exists; pass --force")
        with open(out, "rb") as fh:
            self.assertEqual(fh.read(), b"OLD CONTENT")

    def test_clean_existing_output_with_force(self):
        d = self._scratch()
        out = os.path.join(d, "out.pdf")
        with open(out, "wb") as fh:
            fh.write(b"OLD CONTENT")
        proc = helpers.run(PDFGUARD, "clean", self.evil, "-o", out, "--force")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, "rb") as fh:
            data = fh.read()
        self.assertNotEqual(data, b"OLD CONTENT")
        self.assertTrue(data.startswith(b"%PDF-"))

    # -- raster dpi validation ----------------------------------------------

    def test_clean_raster_dpi_below_range(self):
        # The dpi check is an explicit die(), not an argparse choice error,
        # so the exit code is 1 (pdfguard.py:729-730), not argparse's 2.
        out = os.path.join(self._scratch(), "out.pdf")
        proc = helpers.run(PDFGUARD, "clean", self.evil, "-o", out,
                           "--mode", "raster", "--dpi", "10")
        assert_tool_error(self, proc, "out of the sensible range")
        self.assertFalse(os.path.exists(out))

    def test_clean_raster_dpi_above_range(self):
        out = os.path.join(self._scratch(), "out.pdf")
        proc = helpers.run(PDFGUARD, "clean", self.evil, "-o", out,
                           "--mode", "raster", "--dpi", "5000")
        assert_tool_error(self, proc, "out of the sensible range")
        self.assertFalse(os.path.exists(out))


class DocxguardErrorTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.fix = helpers.fixtures()
        cls.evil = cls.fix["evil.docx"]

    def _scratch(self):
        d = tempfile.mkdtemp(prefix="docxguard-test.")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        return d

    def _write(self, name, data):
        d = self._scratch()
        p = os.path.join(d, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    # -- input errors ------------------------------------------------------

    def test_missing_input_file(self):
        p = os.path.join(self._scratch(), "nope.docx")
        assert_tool_error(self, helpers.run(DOCXGUARD, "scan", p),
                          "no such file")

    def test_input_is_directory(self):
        d = self._scratch()
        for cmd in (("scan", d), ("clean", d, "-o", os.path.join(d, "o.docx"))):
            assert_tool_error(self, helpers.run(DOCXGUARD, *cmd),
                              "is a directory, not an OOXML file")

    def test_empty_input(self):
        p = self._write("empty.docx", b"")
        assert_tool_error(self, helpers.run(DOCXGUARD, "scan", p), "is empty")

    def test_wrong_type_pdf_given_to_docxguard(self):
        assert_tool_error(
            self, helpers.run(DOCXGUARD, "scan", self.fix["evil_flat.pdf"]),
            "looks like a PDF")

    def test_legacy_ole2_doc(self):
        p = self._write("legacy.doc", OLE2_MAGIC + b"PADDING" * 64)
        assert_tool_error(self, helpers.run(DOCXGUARD, "scan", p),
                          "legacy OLE2 Office file")

    def test_non_zip_garbage(self):
        p = self._write("garbage.docx", b"this is not a zip file at all")
        assert_tool_error(self, helpers.run(DOCXGUARD, "scan", p),
                          "is not a zip archive")

    def test_zip_without_content_types(self):
        import zipfile
        p = os.path.join(self._scratch(), "noct.docx")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("word/document.xml", "<x/>")
        assert_tool_error(self, helpers.run(DOCXGUARD, "scan", p),
                          "no [Content_Types].xml")

    @unittest.skipUnless(shutil.which("zip"), "zip(1) is not installed")
    def test_password_protected_docx(self):
        # Build an encrypted (ZipCrypto) OOXML package with zip(1): the
        # general-purpose encryption flag bit is set on every entry, which
        # check_input rejects (docxguard.py:670-672).
        d = self._scratch()
        src = os.path.join(d, "src")
        os.mkdir(src)
        import zipfile
        with zipfile.ZipFile(self.evil) as z:
            z.extractall(src)
        locked = os.path.join(d, "locked.docx")
        subprocess.run(["zip", "-q", "-r", "-P", "s3cret",
                        os.path.abspath(locked), "."],
                       cwd=src, capture_output=True, check=True)
        assert_tool_error(self, helpers.run(DOCXGUARD, "scan", locked),
                          "password protected")

    # -- clean output-path errors ------------------------------------------

    def test_clean_output_equals_input(self):
        out = os.path.join(self._scratch(), "same.docx")
        shutil.copy(self.evil, out)
        assert_tool_error(
            self, helpers.run(DOCXGUARD, "clean", out, "-o", out),
            "refusing to overwrite the input file")

    def test_clean_output_dir_missing(self):
        out = os.path.join(self._scratch(), "no_such_dir", "out.docx")
        assert_tool_error(
            self, helpers.run(DOCXGUARD, "clean", self.evil, "-o", out),
            "output directory does not exist")

    def test_clean_existing_output_without_force(self):
        d = self._scratch()
        out = os.path.join(d, "out.docx")
        with open(out, "wb") as fh:
            fh.write(b"OLD CONTENT")
        proc = helpers.run(DOCXGUARD, "clean", self.evil, "-o", out)
        assert_tool_error(self, proc, "already exists; pass --force")
        with open(out, "rb") as fh:
            self.assertEqual(fh.read(), b"OLD CONTENT")

    def test_clean_existing_output_with_force(self):
        d = self._scratch()
        out = os.path.join(d, "out.docx")
        with open(out, "wb") as fh:
            fh.write(b"OLD CONTENT")
        proc = helpers.run(DOCXGUARD, "clean", self.evil, "-o", out, "--force")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, "rb") as fh:
            self.assertNotEqual(fh.read(), b"OLD CONTENT")


if __name__ == "__main__":
    unittest.main()
