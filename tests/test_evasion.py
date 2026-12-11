"""Regression tests for ways a PDF could slip past pdfguard.

Each case below once produced a CLEAN scan, a cleaned file that still carried
its payload, or both:

  * names spelled with #xx escapes (/J#61vaScript is /JavaScript)
  * risky dictionaries inside array objects, which were never scanned
    and were copied through the cleaner untouched
  * a second definition of an object number (in an object stream or an
    earlier revision) that the scanner never looked at
  * content the parser could not read (undecodable object stream, missing
    %%EOF), which was silently skipped
"""

import os
import re
import shutil
import sys
import tempfile
import unittest
import zlib

from tests import helpers

sys.path.insert(0, helpers.REPO)
import pdfcore  # noqa: E402

PDFGUARD = helpers.PDFGUARD
PAYLOADS = (b"app.alert", b"cmd.exe", b"evil.example")


def build_pdf(objs, eof=True, extra=b""):
    """A classic-xref PDF from {num: body bytes}. Stream bodies are given
    whole (dict + stream ... endstream). ``extra`` is appended verbatim
    before the xref (for duplicate definitions)."""
    out = bytearray(b"%PDF-1.7\n")
    off = {}
    for n in sorted(objs):
        off[n] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (n, objs[n])
    out += extra
    xref = len(out)
    size = max(objs) + 1
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for n in range(1, size):
        out += (b"%010d 00000 n \n" % off[n]) if n in off else b"0000000000 65535 f \n"
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n" % (size, xref)
    if eof:
        out += b"%%EOF\n"
    return bytes(out)


BASE = {
    1: b"<< /Type /Catalog /Pages 2 0 R >>",
    2: b"<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>",
    3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
}


def scan_json(path):
    import json
    proc = helpers.run(PDFGUARD, "scan", "--json", path)
    if proc.returncode not in (0, 2):
        raise AssertionError("scan failed (%d): %s" % (proc.returncode, proc.stderr))
    return json.loads(proc.stdout)


class EvasionTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pdfguard-evasion.")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def write(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def kinds(self, path):
        r = scan_json(path)
        return r["verdict"], {f["kind"] for f in r["findings"]}

    def assert_cleans(self, path):
        """Surgical clean succeeds, no payload bytes remain, rescan CLEAN."""
        out = path[:-4] + ".clean.pdf"
        proc = helpers.run(PDFGUARD, "clean", "-q", path, "-o", out)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with open(out, "rb") as fh:
            data = fh.read()
        for p in PAYLOADS:
            self.assertNotIn(p, data, "payload %r survived cleaning" % p)
        self.assertEqual(scan_json(out)["verdict"], "CLEAN")
        return out


class CanonicalNameTests(unittest.TestCase):
    def test_escapes_decode(self):
        self.assertEqual(pdfcore.canonical_name(b"J#61vaScript"), b"JavaScript")
        self.assertEqual(pdfcore.canonical_name(b"#4A#53"), b"JS")

    def test_bytes_that_need_escaping_stay_escaped(self):
        self.assertEqual(pdfcore.canonical_name(b"Times#20New"), b"Times#20New")
        self.assertEqual(pdfcore.canonical_name(b"a#2fb"), b"a#2Fb")
        self.assertEqual(pdfcore.canonical_name(b"bad#zz"), b"bad#23zz")

    def test_strings_and_hex_strings_untouched(self):
        buf = b"<< /K#65y (/J#61vaScript) /H <4A23> >>"
        self.assertEqual(pdfcore.canonical_names(buf),
                         b"<< /Key (/J#61vaScript) /H <4A23> >>")


class HexEscapedNameTests(EvasionTestBase):
    def setUp(self):
        super().setUp()
        with open(helpers.fixtures()["evil_flat.pdf"], "rb") as fh:
            self.plain = fh.read()
        hexed = self.plain
        for a, b in ((b"/JavaScript", b"/J#61vaScript"), (b"/JS ", b"/J#53 "),
                     (b"/URI", b"/U#52I"), (b"/Launch", b"/L#61unch"),
                     (b"/OpenAction", b"/Op#65nAction"), (b"/AA ", b"/A#41 ")):
            hexed = hexed.replace(a, b)
        self.assertNotEqual(hexed, self.plain)
        self.hexed = self.write("hex.pdf", hexed)
        self.plainp = self.write("plain.pdf", self.plain)

    def test_scan_sees_through_escapes(self):
        _, plain = self.kinds(self.plainp)
        verdict, hexed = self.kinds(self.hexed)
        self.assertEqual(verdict, "LIKELY BLOCKED")
        for k in ("JS", "JavaScript", "URI", "Launch", "OpenAction", "AA"):
            self.assertIn(k, hexed)
        self.assertEqual(plain, hexed)

    def test_clean_removes_escaped_payloads(self):
        out = self.assert_cleans(self.hexed)
        with open(out, "rb") as fh:
            self.assertIsNone(re.search(rb"/J#|/L#|/U#", fh.read()))


class ArrayObjectTests(EvasionTestBase):
    def test_js_in_next_array(self):
        # An outline entry's harmless GoTo chains, via /Next, to an array
        # object holding a JavaScript action.
        objs = dict(BASE)
        objs[1] = b"<< /Type /Catalog /Pages 2 0 R /Outlines 9 0 R >>"
        objs[9] = b"<< /Type /Outlines /First 10 0 R /Last 10 0 R /Count 1 >>"
        objs[10] = (b"<< /Title (Intro) /Parent 9 0 R "
                    b"/A << /S /GoTo /D [3 0 R /Fit] /Next 8 0 R >> >>")
        objs[8] = b"[ << /S /JavaScript /JS (app.alert('next')) >> ]"
        p = self.write("next.pdf", build_pdf(objs))
        verdict, kinds = self.kinds(p)
        self.assertEqual(verdict, "LIKELY BLOCKED")
        self.assertIn("JS", kinds)
        self.assert_cleans(p)

    def test_inline_link_annotations_in_array_object(self):
        objs = dict(BASE)
        objs[3] = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots 7 0 R >>"
        objs[7] = (b"[ << /Type /Annot /Subtype /Link /Rect [0 0 100 100] "
                   b"/A << /S /URI /URI (https://evil.example/arr) >> >> ]")
        p = self.write("annots.pdf", build_pdf(objs))
        _, kinds = self.kinds(p)
        self.assertIn("URI", kinds)
        self.assertIn("external-target", kinds)
        self.assert_cleans(p)


class ShadowedDefinitionTests(EvasionTestBase):
    def test_object_stream_copy_behind_top_level_decoy(self):
        payload = b"<< /S /JavaScript /JS (app.alert('shadow')) >>"
        index = b"8 0 "
        stm = index + payload
        objs = dict(BASE)
        objs[8] = b"<< /Type /Decoy >>"
        objs[9] = (b"<< /Type /ObjStm /N 1 /First %d /Length %d >>\nstream\n%s\nendstream"
                   % (len(index), len(stm), stm))
        p = self.write("shadow.pdf", build_pdf(objs))
        _, kinds = self.kinds(p)
        self.assertIn("JS", kinds)

    def test_earlier_revision_still_scanned(self):
        objs = dict(BASE)
        objs[8] = b"<< /Type /Decoy >>"
        early = b"8 0 obj\n<< /S /JavaScript /JS (app.alert('old')) >>\nendobj\n"
        data = build_pdf(objs)
        # Put the malicious definition first, so the decoy supersedes it.
        data = data.replace(b"%PDF-1.7\n", b"%PDF-1.7\n" + early, 1)
        p = self.write("revision.pdf", data)
        _, kinds = self.kinds(p)
        self.assertIn("JS", kinds)


class HiddenInStreamTests(EvasionTestBase):
    """Objects tucked inside another object's stream data, with a malformed
    dictionary so the raw-byte scan skips them, while the xref aims a viewer
    straight at them. poppler keeps the entries before the bad key, so it
    sees the catalog's /OpenAction. (Found by adversarial review.)"""

    def hidden_pdf(self, aim_xref=True):
        evil_catalog = (b"1 0 obj << /Type /Catalog /Pages 2 0 R "
                        b"/OpenAction 9 0 R junk >> endobj")
        evil_action = b"9 0 obj << /S /JavaScript /JS (app.alert('pwn')) junk >> endobj"
        img = b"\x00" + evil_catalog + b"\n" + evil_action + b"\n" + b"\x00" * 8
        objs = dict(BASE)
        objs[3] = (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                   b"/Resources << /XObject << /Im0 4 0 R >> >> >>")
        objs[4] = (b"<< /Type /XObject /Subtype /Image /Width 4 /Height 4 "
                   b"/ColorSpace /DeviceGray /BitsPerComponent 8 /Length %d >>"
                   b"\nstream\n%s\nendstream" % (len(img), img))
        data = build_pdf(objs)
        if aim_xref:
            # Repoint xref entries 1 and 9 at the copies in the image data.
            xref = data.rindex(b"\nxref\n") + 1
            head, tail = data[:xref], data[xref:]
            lines = tail.split(b"\n")
            entries = lines[3:3 + 4]   # objects 1..4
            entries[0] = b"%010d 00000 n " % head.index(evil_catalog)
            size = 10
            new = [b"xref", b"0 %d" % size, b"0000000000 65535 f "] + entries
            new += [b"0000000000 65535 f "] * 4
            new += [b"%010d 00000 n " % head.index(evil_action)]
            new += [b"trailer", b"<< /Size %d /Root 1 0 R >>" % size,
                    b"startxref", b"%d" % xref, b"%%EOF", b""]
            data = head + b"\n".join(new)
        else:
            # No usable xref at all: a viewer rebuilds it by scanning.
            data = data[: data.rindex(b"\nxref\n") + 1] + b"%%EOF\n"
        return self.write("hidden.pdf", data)

    def test_xref_aimed_into_stream_is_not_clean(self):
        verdict, kinds = self.kinds(self.hidden_pdf())
        self.assertEqual(verdict, "LIKELY BLOCKED")
        self.assertIn("parse-error", kinds)

    def test_hidden_object_with_no_xref_is_not_clean(self):
        verdict, kinds = self.kinds(self.hidden_pdf(aim_xref=False))
        self.assertEqual(verdict, "LIKELY BLOCKED")
        self.assertIn("parse-error", kinds)

    def test_startxref_aimed_at_table_in_stream_is_not_clean(self):
        # The hidden catalog and action, plus a second xref table, all live
        # in the image data; startxref points a viewer at that table, while
        # an honest-looking table sits at the end of the file. A comment
        # after "xref" used to stop this parser reading the hidden table.
        # poppler: JavaScript yes. (Found by the second adversarial review.)
        evil_catalog = (b"1 0 obj << /Type /Catalog /Pages 2 0 R "
                        b"/OpenAction 9 0 R junk >> endobj")
        evil_action = b"9 0 obj << /S /JavaScript /JS (app.alert('pwn')) junk >> endobj"
        pre = b"\x00" + evil_catalog + b"\n" + evil_action + b"\n"

        def image(table):
            img = pre + table
            return (b"<< /Type /XObject /Subtype /Image /Width 4 /Height 4 "
                    b"/ColorSpace /DeviceGray /BitsPerComponent 8 /Length %d >>"
                    b"\nstream\n%s\nendstream" % (len(img), img))

        def table(offsets):
            t = b"xref\n% comment\n0 10\n0000000000 65535 f \n"
            for n in range(1, 10):
                t += (b"%010d 00000 n \n" % offsets[n]) if n in offsets \
                    else b"0000000000 65535 f \n"
            return t + b"trailer\n<< /Size 10 /Root 1 0 R >>\n"

        objs = dict(BASE)
        objs[4] = image(table({}))           # sized placeholder (fixed width)
        data = build_pdf(objs)
        offs = {n: data.index(b"\n%d 0 obj\n" % n) + 1 for n in (2, 3, 4)}
        offs[1] = data.index(evil_catalog)
        offs[9] = data.index(evil_action)
        objs[4] = image(table(offs))
        data = build_pdf(objs)
        hidden = data.index(b"xref\n% comment")
        data = re.sub(rb"startxref\n\d+", b"startxref\n%d" % hidden, data)
        verdict, kinds = self.kinds(self.write("hidden-table.pdf", data))
        self.assertEqual(verdict, "LIKELY BLOCKED")
        self.assertIn("parse-error", kinds)

    def test_stale_xref_alone_is_not_a_problem(self):
        # Offsets that are merely wrong (the file was edited) must not count.
        data = build_pdf(dict(BASE)).replace(b"/Count 1", b"/Count   1")
        verdict, kinds = self.kinds(self.write("stale.pdf", data))
        self.assertNotIn("parse-error", kinds)


class AbbreviatedFilterTests(EvasionTestBase):
    def test_objstm_with_fl_filter_is_decoded(self):
        payload = b"<< /S /JavaScript /JS (app.alert('fl')) >>"
        stm = zlib.compress(b"8 0 " + payload)
        objs = dict(BASE)
        objs[9] = (b"<< /Type /ObjStm /N 1 /First 4 /Filter /Fl /Length %d >>"
                   b"\nstream\n%s\nendstream" % (len(stm), stm))
        verdict, kinds = self.kinds(self.write("fl.pdf", build_pdf(objs)))
        self.assertIn("JS", kinds)
        self.assertNotIn("parse-error", kinds)


class ParseProblemTests(EvasionTestBase):
    def lzw_objstm_pdf(self):
        objs = dict(BASE)
        junk = b"\x80\x0b\x60\x50\x22\x0c\x0c\x85\x01"
        objs[9] = (b"<< /Type /ObjStm /N 1 /First 4 /Filter /LZWDecode /Length %d >>"
                   b"\nstream\n%s\nendstream" % (len(junk), junk))
        return self.write("lzw.pdf", build_pdf(objs))

    def test_undecodable_object_stream_is_not_clean(self):
        verdict, kinds = self.kinds(self.lzw_objstm_pdf())
        self.assertEqual(verdict, "LIKELY BLOCKED")
        self.assertIn("parse-error", kinds)

    def test_surgical_refuses_unparsed_content(self):
        p = self.lzw_objstm_pdf()
        proc = helpers.run(PDFGUARD, "clean", "-q", p, "-o", p + ".out.pdf")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("refusing a surgical clean", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertFalse(os.path.exists(p + ".out.pdf"))

    @unittest.skipUnless(shutil.which("gs"), "ghostscript is not installed")
    def test_raster_handles_unparsed_content(self):
        p = self.lzw_objstm_pdf()
        out = p + ".out.pdf"
        proc = helpers.run(PDFGUARD, "clean", "-q", "--mode", "raster", p, "-o", out)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(scan_json(out)["verdict"], "CLEAN")

    def test_missing_eof_is_not_clean(self):
        p = self.write("noeof.pdf", build_pdf(dict(BASE), eof=False))
        verdict, kinds = self.kinds(p)
        self.assertIn("parse-error", kinds)
        self.assertEqual(verdict, "LIKELY BLOCKED")

    def test_well_formed_minimal_pdf_is_clean(self):
        # Guard against the checks above firing on ordinary files.
        p = self.write("ok.pdf", build_pdf(dict(BASE)))
        verdict, kinds = self.kinds(p)
        self.assertEqual(verdict, "CLEAN", kinds)


if __name__ == "__main__":
    unittest.main()
