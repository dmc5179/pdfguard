"""End-to-end pipeline tests: scan -> clean -> rescan for pdfguard and docxguard.

Each test drives the real tool scripts as subprocesses (via tests.helpers.run)
inside a temp directory, asserting on the machine-readable `scan --json`
output, the `pdftotext`/`zipfile` view of the sanitized copy, and the raw
output bytes.

The "real sample" tests use the customer RFI documents in the parent
directory (read-only, never copied into the repo) and are skipped when those
files are absent.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from tests import helpers

PDFGUARD = helpers.PDFGUARD
DOCXGUARD = helpers.DOCXGUARD

REAL_PDF = ("/home/danclark/workspace/dto-processing/"
            "Red-Hat-Response-to-IC-Network-Management-RFI.pdf")
REAL_DOCX = ("/home/danclark/workspace/dto-processing/"
             "Red-Hat-Response-to-IC-Network-Mgmt-RFI---Final.docx")

FIXTURE_TEXT = "pdfguard fixture page"

# Raw byte tokens that must not survive anywhere in a cleaned PDF
# (tests/test_pipeline.py spec; matches the payload strings of
# make_test_pdfs.py).
FORBIDDEN_PDF_BYTES = [
    b"/JavaScript", b"/JS", b"/Launch", b"/URI", b"/EmbeddedFile",
    b"/OpenAction", b"evil.example", b"cmd.exe", b"payload.exe", b"192.168",
]

# Strings that must not survive in the concatenated XML of a cleaned DOCX.
# Note "INCLUDEPICTURE" is checked separately in *field instructions* only:
# the fixture's visible cached field result ("INCLUDEPICTURE RESULT TEXT",
# make_test_docx.py:95) is plain display text that docxguard deliberately
# keeps (docxguard.py:414-419), like pdftotext-visible URLs in a PDF.
FORBIDDEN_DOCX_STRINGS = [
    "evil.example", "DDEAUTO", "INCLUDETEXT", "vbaProject", "payload.exe",
]
# ... and these must not appear in any zip entry name.
FORBIDDEN_DOCX_PATH_PARTS = ["..\\", "../"]


def scan_json(tool, path):
    """Run `scan --json`; return the parsed dict (exit 2 = findings, fine)."""
    proc = helpers.run(tool, "scan", path, "--json")
    assert proc.returncode in (0, 2), (proc.returncode, proc.stderr)
    return json.loads(proc.stdout)


def pdf_text(path):
    """Page text of a PDF via pdftotext (stdout)."""
    proc = subprocess.run(["pdftotext", "-q", path, "-"],
                          capture_output=True, text=True, errors="replace")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def pdf_page_count(path):
    proc = subprocess.run(["pdfinfo", path], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    m = re.search(r"^Pages:\s+(\d+)", proc.stdout, re.M)
    assert m, proc.stdout
    return int(m.group(1))


class PipelineTestBase(unittest.TestCase):

    def _tmp(self):
        d = tempfile.TemporaryDirectory(prefix="pdfguard-pipeline.")
        self.addCleanup(d.cleanup)
        return d.name


class PdfSurgicalPipelineTests(PipelineTestBase):
    """scan -> clean --mode surgical -> rescan, for both PDF fixtures."""

    @classmethod
    def setUpClass(cls):
        cls.fix = helpers.fixtures()

    def _pipeline(self, fixture_name):
        src = self.fix[fixture_name]
        out = os.path.join(self._tmp(), "out.pdf")

        before = scan_json(PDFGUARD, src)
        self.assertEqual(before["verdict"], "LIKELY BLOCKED")

        proc = helpers.run(PDFGUARD, "clean", src, "-o", out,
                           "--mode", "surgical", "-q")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        after = scan_json(PDFGUARD, out)
        self.assertEqual(after["verdict"], "CLEAN")
        self.assertEqual(after["findings"], [])

        with open(out, "rb") as fh:
            raw = fh.read()
        for token in FORBIDDEN_PDF_BYTES:
            self.assertNotIn(token, raw,
                             "forbidden bytes %r survived surgical clean" % token)
        self.assertIn(FIXTURE_TEXT, pdf_text(out))
        return before, raw

    def test_evil_flat_surgical_pipeline(self):
        self._pipeline("evil_flat.pdf")

    def test_evil_objstm_surgical_pipeline(self):
        # The ObjStm fixture hides every payload in a compressed object
        # stream, so a raw grep sees nothing -- assert that explicitly to
        # prove the scanner (which inflates ObjStms) beats grep.
        with open(self.fix["evil_objstm.pdf"], "rb") as fh:
            raw_before = fh.read()
        self.assertNotIn(b"evil.example", raw_before)
        before, raw = self._pipeline("evil_objstm.pdf")
        self.assertTrue(before["findings"], "scanner must still report findings")


class PdfRebuildRasterPipelineTests(PipelineTestBase):
    """Same pipeline through --mode rebuild and --mode raster (needs gs)."""

    @classmethod
    def setUpClass(cls):
        cls.fix = helpers.fixtures()
        cls.have_gs = shutil.which("gs") is not None

    def _clean(self, fixture_name, mode):
        src = self.fix[fixture_name]
        out = os.path.join(self._tmp(), "out.pdf")
        before = scan_json(PDFGUARD, src)
        self.assertEqual(before["verdict"], "LIKELY BLOCKED")
        proc = helpers.run(PDFGUARD, "clean", src, "-o", out,
                           "--mode", mode, "-q")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return out

    def _assert_rescanned_clean(self, out, pages_before):
        after = scan_json(PDFGUARD, out)
        self.assertEqual(after["verdict"], "CLEAN")
        self.assertEqual(after["findings"], [])
        self.assertEqual(pdf_page_count(out), pages_before)
        with open(out, "rb") as fh:
            raw = fh.read()
        for token in FORBIDDEN_PDF_BYTES:
            self.assertNotIn(token, raw)
        return after

    @unittest.skipUnless(shutil.which("gs"), "ghostscript (gs) not installed")
    def test_rebuild_pipeline(self):
        src = self.fix["evil_flat.pdf"]
        out = self._clean("evil_flat.pdf", "rebuild")
        self._assert_rescanned_clean(out, pdf_page_count(src))
        self.assertIn(FIXTURE_TEXT, pdf_text(out))

    @unittest.skipUnless(shutil.which("gs"), "ghostscript (gs) not installed")
    def test_raster_pipeline(self):
        src = self.fix["evil_flat.pdf"]
        out = self._clean("evil_flat.pdf", "raster")
        self._assert_rescanned_clean(out, pdf_page_count(src))
        # Rasterizing flattens the pages to bitmaps: no extractable text.
        self.assertEqual(pdf_text(out).strip(), "")


class DocxPipelineTests(PipelineTestBase):

    @classmethod
    def setUpClass(cls):
        cls.fix = helpers.fixtures()

    def test_evil_docx_pipeline(self):
        src = self.fix["evil.docx"]
        out = os.path.join(self._tmp(), "out.docx")

        before = scan_json(DOCXGUARD, src)
        self.assertEqual(before["verdict"], "LIKELY BLOCKED")

        proc = helpers.run(DOCXGUARD, "clean", src, "-o", out, "-q")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        after = scan_json(DOCXGUARD, out)
        self.assertEqual(after["verdict"], "CLEAN")
        bad_sev = [f for f in after["findings"]
                   if f["severity"] in ("CRITICAL", "HIGH", "MEDIUM")]
        self.assertEqual(bad_sev, [])

        # The output must be a structurally valid zip...
        with zipfile.ZipFile(out) as z:
            self.assertIsNone(z.testzip())
            names = z.namelist()
            for part in FORBIDDEN_DOCX_PATH_PARTS:
                for n in names:
                    self.assertNotIn(part, n,
                                     "path traversal entry %r survived" % n)
            # ...whose XML parts carry none of the payload strings.
            blob = "".join(
                z.read(n).decode("utf-8", "replace") for n in names
                if n.endswith((".xml", ".rels")))
        for s in FORBIDDEN_DOCX_STRINGS:
            self.assertNotIn(s, blob, "string %r survived the clean" % s)
        # "INCLUDEPICTURE" must be gone from every field *instruction*
        # (instrText elements / fldSimple instr attributes). The visible
        # cached result text of the fixture's field is display text that
        # docxguard keeps on purpose -- see the module docstring.
        instructions = re.findall(
            r"<w:instrText[^>]*>([^<]*)</w:instrText>|w:instr=\"([^\"]*)\"",
            blob)
        joined = "".join(a or b for a, b in instructions)
        for s in FORBIDDEN_DOCX_STRINGS + ["INCLUDEPICTURE"]:
            self.assertNotIn(s, joined,
                             "field instruction %r survived the clean" % s)


class RealSamplePdfTests(PipelineTestBase):
    """The customer RFI PDF: AT RISK -> CLEAN, text preserved (surgical)."""

    @unittest.skipUnless(os.path.exists(REAL_PDF), "real RFI PDF not present")
    def test_real_pdf_surgical_pipeline(self):
        out = os.path.join(self._tmp(), "rfi.clean.pdf")

        before = scan_json(PDFGUARD, REAL_PDF)
        self.assertEqual(before["verdict"], "AT RISK")

        proc = helpers.run(PDFGUARD, "clean", REAL_PDF, "-o", out,
                           "--mode", "surgical", "-q")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        after = scan_json(PDFGUARD, out)
        self.assertEqual(after["verdict"], "CLEAN")

        # Surgical mode copies page content streams byte for byte
        # (pdfguard.py:409-414), so extracted text must be identical.
        self.assertEqual(pdf_text(REAL_PDF), pdf_text(out))


class RealSampleDocxTests(PipelineTestBase):
    """The customer RFI DOCX: AT RISK -> CLEAN, document text preserved."""

    @unittest.skipUnless(os.path.exists(REAL_DOCX), "real RFI DOCX not present")
    def test_real_docx_verdicts(self):
        out = os.path.join(self._tmp(), "rfi.clean.docx")
        before = scan_json(DOCXGUARD, REAL_DOCX)
        self.assertEqual(before["verdict"], "AT RISK")
        proc = helpers.run(DOCXGUARD, "clean", REAL_DOCX, "-o", out, "-q")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        after = scan_json(DOCXGUARD, out)
        self.assertEqual(after["verdict"], "CLEAN")

    @unittest.skipUnless(os.path.exists(REAL_DOCX), "real RFI DOCX not present")
    def test_real_docx_text_preserved(self):
        # Visible text must survive cleaning. Field *instructions* are not
        # visible text: docxguard blanks the instruction of every risky field
        # (e.g. `HYPERLINK "https://..." \h`, docxguard.py:414-434) and keeps
        # the cached result the reader sees. So compare with <w:instrText>
        # elements and the w:instr attribute of simple fields left out.
        out = os.path.join(self._tmp(), "rfi.clean.docx")
        proc = helpers.run(DOCXGUARD, "clean", REAL_DOCX, "-o", out, "-q")
        self.assertEqual(proc.returncode, 0, proc.stderr)

        def visible_text(path):
            with zipfile.ZipFile(path) as z:
                xml = z.read("word/document.xml").decode("utf-8", "replace")
            xml = re.sub(r"<w:instrText\b[^>]*>.*?</w:instrText>", "", xml,
                         flags=re.S)
            return re.sub(r"<[^>]+>", "", xml)

        self.assertEqual(visible_text(REAL_DOCX), visible_text(out))
