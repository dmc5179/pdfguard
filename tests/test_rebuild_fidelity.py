"""Rebuild-fidelity tests: does `clean --mode rebuild` change what the
reader sees?

Both the original and the sanitized copy are rendered page by page with
`pdftoppm -r 50` (PPM, P6), and each page pair is compared in pure Python:
the fraction of pixels whose max channel difference exceeds 32.

Measured 2026-12-11 with poppler 26.01.0 and ghostscript 10.06.0 on the
machine that authored these tests:

  evil_flat.pdf, --mode rebuild:
      page 1  frac = 0.001741          -> worst = 0.001741
      threshold = max(0.01, 2 * 0.001741) = 0.01
  Red-Hat-Response-to-IC-Network-Management-RFI.pdf, --mode rebuild:
      page  1 0.000599   page  2 0.000163   page  3 0.000090
      page  4 0.041844   page  5 0.000595   page  6 0.001698
      page  7 0.000398   page  8 0.000248   page  9 0.000295
      page 10 0.000000
      worst = 0.041844 -> threshold = max(0.01, 2 * 0.041844) = 0.083688
  --mode surgical:
      RFI PDF: 0.000000 on every page (pixel-identical, as claimed).
      evil_flat.pdf: 0.001741, but every differing pixel lies inside the
      /Rect of an annotation that surgical mode removes by design: the URI
      link's default border ([72 690 300 720], poppler draws it) and the
      FileAttachment icon ([320 690 340 710], drawn by poppler only while
      the /FS file spec is resolvable -- the clean strips /FS to defuse the
      attachment). Page *content* is pixel-identical; only removed
      annotation appearance differs. The test asserts exactly that:
      fraction 0.0 outside the removed annotations' rects.

Raster mode is not compared here: it flattens pages to bitmaps by design.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

from tests import helpers

PDFGUARD = helpers.PDFGUARD

REAL_PDF = ("/home/danclark/workspace/dto-processing/"
            "Red-Hat-Response-to-IC-Network-Management-RFI.pdf")

DPI = 50
MAX_CHANNEL_DIFF = 32

# Measured values (see module docstring); thresholds follow the formula
# max(0.01, 2 x worst measured page) from the test plan.
MEASURED_WORST_FLAT = 0.001741
MEASURED_WORST_RFI = 0.041844
THRESH_FLAT = max(0.01, 2 * MEASURED_WORST_FLAT)          # 0.01
THRESH_RFI = max(0.01, 2 * MEASURED_WORST_RFI)            # 0.083688

# Fixture annotation rects (make_test_pdfs.py:38-45), expanded to pixel
# boxes at DPI with 2 px slack. y is measured from the top of a 792 pt page.
def _rect_to_px(x0, y0, x1, y1, page_h=792.0, slack=2.0):
    s = DPI / 72.0
    return (x0 * s - slack, (page_h - y1) * s - slack,
            x1 * s + slack, (page_h - y0) * s + slack)


FIXTURE_ANNOT_PIXEL_RECTS = [
    _rect_to_px(72, 690, 300, 720),    # /Link 7 0 R (URI beacon)
    _rect_to_px(320, 690, 340, 710),   # /FileAttachment 8 0 R (payload.exe)
]


def render_pages(pdf, dpi=DPI):
    """Render every page of `pdf` to PPM (P6) files; return sorted paths."""
    outdir = tempfile.mkdtemp(prefix="pdfguard-render.")
    proc = subprocess.run(
        ["pdftoppm", "-r", str(dpi), pdf, os.path.join(outdir, "pg")],
        capture_output=True, text=True)
    if proc.returncode != 0:
        shutil.rmtree(outdir, ignore_errors=True)
        raise AssertionError("pdftoppm failed on %s: %s" % (pdf, proc.stderr))
    pages = sorted(
        os.path.join(outdir, n) for n in os.listdir(outdir)
        if n.endswith(".ppm"))
    return pages, outdir


def read_ppm(path):
    """Parse a binary PPM (P6); return (width, height, pixel bytes)."""
    with open(path, "rb") as fh:
        data = fh.read()
    m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+(\d+)\s", data)
    if not m or m.group(3) != b"255":
        raise AssertionError("not a maxval-255 P6 PPM: %s" % path)
    w, h = int(m.group(1)), int(m.group(2))
    body = data[m.end():]
    if len(body) < w * h * 3:
        raise AssertionError("truncated PPM body: %s" % path)
    return w, h, body


def diff_fraction(path_a, path_b):
    """Fraction of pixels whose max channel difference exceeds 32.

    Returns None when the two pages have different pixel dimensions.
    """
    w1, h1, a = read_ppm(path_a)
    w2, h2, b = read_ppm(path_b)
    if (w1, h1) != (w2, h2):
        return None
    over = 0
    n = w1 * h1 * 3
    for i in range(0, n, 3):
        d = max(abs(a[i] - b[i]), abs(a[i + 1] - b[i + 1]),
                abs(a[i + 2] - b[i + 2]))
        if d > MAX_CHANNEL_DIFF:
            over += 1
    return over / float(w1 * h1)


def diff_pixel_coords(path_a, path_b):
    """(x, y) of every differing pixel (max channel difference > 32)."""
    w, h, a = read_ppm(path_a)
    _, _, b = read_ppm(path_b)
    coords = []
    n = min(len(a), len(b))
    for i in range(0, n, 3):
        d = max(abs(a[i] - b[i]), abs(a[i + 1] - b[i + 1]),
                abs(a[i + 2] - b[i + 2]))
        if d > MAX_CHANNEL_DIFF:
            px = i // 3
            coords.append((px % w, px // w))
    return coords


def pdfinfo_page_sizes(path):
    """Per-page 'Page N size: W x H pts' strings, in page order."""
    n_pages = 0
    proc = subprocess.run(["pdfinfo", path], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    m = re.search(r"^Pages:\s+(\d+)", proc.stdout, re.M)
    n_pages = int(m.group(1))
    proc = subprocess.run(
        ["pdfinfo", "-f", "1", "-l", str(n_pages), path],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    sizes = re.findall(r"^Page\s+\d+ size:\s*(.+)$", proc.stdout, re.M)
    assert len(sizes) == n_pages, (sizes, proc.stdout)
    return sizes


def clean_rebuild(src, out):
    proc = helpers.run(PDFGUARD, "clean", src, "-o", out,
                       "--mode", "rebuild", "-q")
    assert proc.returncode == 0, proc.stderr


def clean_surgical(src, out):
    proc = helpers.run(PDFGUARD, "clean", src, "-o", out,
                       "--mode", "surgical", "-q")
    assert proc.returncode == 0, proc.stderr


def compare_pages(self, src, cleaned, threshold):
    """Shared per-page comparison; returns the measured fractions."""
    orig_pages, d1 = render_pages(src)
    new_pages, d2 = render_pages(cleaned)
    self.addCleanup(shutil.rmtree, d1, ignore_errors=True)
    self.addCleanup(shutil.rmtree, d2, ignore_errors=True)

    self.assertEqual(
        len(new_pages), len(orig_pages),
        "page count changed: %d -> %d" % (len(orig_pages), len(new_pages)))
    self.assertEqual(pdfinfo_page_sizes(cleaned), pdfinfo_page_sizes(src),
                     "page sizes changed")

    fracs = []
    for i, (pa, pb) in enumerate(zip(orig_pages, new_pages), 1):
        frac = diff_fraction(pa, pb)
        self.assertIsNotNone(
            frac, "page %d: rendered size differs between original and output"
            % i)
        fracs.append(frac)
        self.assertLessEqual(
            frac, threshold,
            "page %d pixel-difference fraction %.6f exceeds threshold %.6f"
            % (i, frac, threshold))
    return fracs


@unittest.skipUnless(shutil.which("gs") and shutil.which("pdftoppm"),
                     "gs or pdftoppm not installed")
class RebuildFidelityTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.fix = helpers.fixtures()

    def _tmp(self):
        d = tempfile.TemporaryDirectory(prefix="pdfguard-fidelity.")
        self.addCleanup(d.cleanup)
        return d.name

    def test_evil_flat_rebuild_fidelity(self):
        src = self.fix["evil_flat.pdf"]
        out = os.path.join(self._tmp(), "out.pdf")
        clean_rebuild(src, out)
        fracs = compare_pages(self, src, out, THRESH_FLAT)
        # Measured worst page was 0.001741 (module docstring); the assertion
        # threshold is max(0.01, 2 x worst) = 0.01.
        self.assertLessEqual(max(fracs), THRESH_FLAT)

    @unittest.skipUnless(os.path.exists(REAL_PDF), "real RFI PDF not present")
    def test_real_rfi_rebuild_fidelity(self):
        out = os.path.join(self._tmp(), "out.pdf")
        clean_rebuild(REAL_PDF, out)
        fracs = compare_pages(self, REAL_PDF, out, THRESH_RFI)
        # Measured worst page was 0.041844 (page 4, module docstring);
        # threshold = max(0.01, 2 x worst) = 0.083688.
        self.assertLessEqual(max(fracs), THRESH_RFI)

    def test_evil_flat_surgical_pixel_identical(self):
        # Surgical mode is documented as pixel-identical (pdfguard.py:409-414,
        # 684-686). For this fixture the only legitimate difference is the
        # appearance of annotations the clean removes by design (see module
        # docstring), so assert (a) the overall fraction stays tiny and
        # (b) every differing pixel lies inside a removed annotation's rect.
        src = self.fix["evil_flat.pdf"]
        out = os.path.join(self._tmp(), "out.pdf")
        clean_surgical(src, out)
        orig_pages, d1 = render_pages(src)
        new_pages, d2 = render_pages(out)
        self.addCleanup(shutil.rmtree, d1, ignore_errors=True)
        self.addCleanup(shutil.rmtree, d2, ignore_errors=True)
        self.assertEqual(len(new_pages), len(orig_pages))
        for i, (pa, pb) in enumerate(zip(orig_pages, new_pages), 1):
            frac = diff_fraction(pa, pb)
            self.assertIsNotNone(frac)
            self.assertLessEqual(
                frac, 0.01,
                "page %d: fraction %.6f outside annotation rects"
                % (i, frac))
            strays = [(x, y) for x, y in diff_pixel_coords(pa, pb)
                      if not any(x0 <= x <= x1 and y0 <= y <= y1
                                 for x0, y0, x1, y1
                                 in FIXTURE_ANNOT_PIXEL_RECTS)]
            self.assertEqual(
                strays, [],
                "page %d: pixels outside removed annotation rects differ: %s"
                % (i, strays[:10]))

    @unittest.skipUnless(os.path.exists(REAL_PDF), "real RFI PDF not present")
    def test_real_rfi_surgical_pixel_identical(self):
        # Measured 0.000000 on all 10 pages -- surgical is pixel-identical.
        out = os.path.join(self._tmp(), "out.pdf")
        clean_surgical(REAL_PDF, out)
        compare_pages(self, REAL_PDF, out, 0.0)
