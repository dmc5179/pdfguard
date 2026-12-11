#!/usr/bin/env python3
"""pdfguard -- inspect a PDF for constructs a cross-domain guard is likely to
block, and produce a sanitized copy.

    pdfguard.py scan  FILE.pdf [--json] [--verbose]
    pdfguard.py clean FILE.pdf [-o OUT.pdf] [--mode surgical|rebuild|raster]

Standard library only. Ghostscript is used for the 'rebuild' and 'raster'
modes; 'surgical' mode needs nothing but Python.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pdfcore  # noqa: E402

CRITICAL, HIGH, MEDIUM, INFO = "CRITICAL", "HIGH", "MEDIUM", "INFO"
SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3}

# A PDF name token appearing anywhere in an object dictionary -- as a key or as
# a value -- that signals the named risk. Guards key off exactly these.
NAME_RISKS = {
    # -- active content: executes or reaches out on open ------------------
    "JS": (CRITICAL, "JavaScript payload"),
    "JavaScript": (CRITICAL, "JavaScript action or name tree"),
    "Launch": (CRITICAL, "Launch action (starts an external application)"),
    "SubmitForm": (CRITICAL, "SubmitForm action (POSTs data to a URL)"),
    "ImportData": (CRITICAL, "ImportData action (reads an external file)"),
    "XFA": (CRITICAL, "XFA dynamic form (XML forms engine)"),
    "RichMedia": (CRITICAL, "Rich media / Flash content"),
    "Movie": (CRITICAL, "Movie annotation or action"),
    "Sound": (CRITICAL, "Sound annotation or action"),
    "3D": (CRITICAL, "Embedded 3D artwork (U3D/PRC)"),
    "Rendition": (CRITICAL, "Rendition (multimedia playback) action"),
    "SetOCGState": (MEDIUM, "SetOCGState action (toggles layer visibility)"),
    # -- references that leave the document -------------------------------
    "GoToR": (CRITICAL, "Remote go-to action (opens another file)"),
    "GoToE": (CRITICAL, "Embedded go-to action"),
    "EmbeddedFile": (CRITICAL, "Embedded file attachment"),
    "EmbeddedFiles": (CRITICAL, "Embedded-file name tree"),
    "Filespec": (HIGH, "File specification (points at another file)"),
    "EF": (HIGH, "Embedded file stream reference"),
    "URI": (HIGH, "External URI action or link target"),
    "URL": (HIGH, "URL-type file system reference"),
    "Collection": (HIGH, "PDF portfolio / collection"),
    # -- interactive form machinery ---------------------------------------
    "AcroForm": (HIGH, "Interactive AcroForm"),
    "Widget": (HIGH, "Form field widget annotation"),
    "SigFlags": (HIGH, "Signature flags (document is or expects signing)"),
    "Screen": (HIGH, "Screen annotation (media playback surface)"),
    "FileAttachment": (CRITICAL, "File attachment annotation"),
    # -- event hooks --------------------------------------------------------
    "OpenAction": (HIGH, "Action triggered when the document opens"),
    "AA": (HIGH, "Additional-actions dictionary (fires on events)"),
    # -- things that merely hide or leak ------------------------------------
    "ObjStm": (MEDIUM, "Compressed object stream (hides objects from scanners)"),
    "Metadata": (MEDIUM, "XMP metadata stream"),
    "PieceInfo": (MEDIUM, "Application-private data blob"),
    "Requirements": (MEDIUM, "Document requirements (may demand a plug-in)"),
    "Encrypt": (HIGH, "Encryption dictionary"),
    "JBIG2Decode": (MEDIUM, "JBIG2 image codec (historically exploited)"),
    "Crypt": (HIGH, "Crypt filter on a stream"),
}

_NAME_TOKEN = re.compile(rb"/([A-Za-z0-9#]+)")


class Finding:
    def __init__(self, severity, kind, detail, where=None, sample=None):
        self.severity = severity
        self.kind = kind
        self.detail = detail
        self.where = where or []
        self.sample = sample or []

    def as_dict(self):
        return {
            "severity": self.severity,
            "kind": self.kind,
            "detail": self.detail,
            "objects": sorted(self.where)[:40],
            "count": len(self.where),
            "samples": self.sample[:10],
        }


def decode_pdf_string(raw):
    """Turn a PDF literal or hex string token into readable text."""
    raw = raw.strip()
    if raw.startswith(b"(") and raw.endswith(b")"):
        body = raw[1:-1]
        out = bytearray()
        i = 0
        while i < len(body):
            c = body[i]
            if c == 0x5C and i + 1 < len(body):
                nxt = body[i + 1]
                mapping = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12}
                if nxt in mapping:
                    out.append(mapping[nxt])
                    i += 2
                    continue
                if 0x30 <= nxt <= 0x37:
                    oct_digits = body[i + 1 : i + 4]
                    m = re.match(rb"[0-7]{1,3}", oct_digits)
                    out.append(int(m.group(0), 8) & 0xFF)
                    i += 1 + len(m.group(0))
                    continue
                out.append(nxt)
                i += 2
                continue
            out.append(c)
            i += 1
        data = bytes(out)
    elif raw.startswith(b"<") and raw.endswith(b">"):
        h = re.sub(rb"[^0-9A-Fa-f]", b"", raw[1:-1])
        if len(h) % 2:
            h += b"0"
        data = bytes.fromhex(h.decode("ascii"))
    else:
        data = raw
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")
    return data.decode("latin-1", "replace")


def extract_uris(doc):
    """Every external target the document can ask a viewer to fetch."""
    uris = set()
    for obj in doc.all_versions():
        d = obj.value_bytes
        if b"/URI" not in d and b"/F" not in d:
            continue
        for m in re.finditer(rb"/(URI|F|UF)[\x00\t\n\x0c\r ]*(\(|<)", d):
            start = m.end() - 1
            try:
                end = pdfcore.value_end(d, start)
            except pdfcore.PdfError:
                continue
            text = decode_pdf_string(d[start:end]).strip()
            if text and not text.startswith("\x00"):
                uris.add(text)
    return uris


def scan(path, run_text_check=True):
    data = open(path, "rb").read()
    doc = pdfcore.Document(data)
    findings = []
    by_kind = {}

    def add(sev, kind, detail, objnum=None, sample=None):
        f = by_kind.get(kind)
        if f is None:
            f = Finding(sev, kind, detail)
            by_kind[kind] = f
            findings.append(f)
        if objnum is not None:
            f.where.append(objnum)
        if sample:
            f.sample.append(sample)

    # ---- anything the parser could not read ------------------------------
    if doc.fatal:
        raise pdfcore.PdfError("; ".join(doc.problems) or "no document structure")
    for p in doc.problems:
        add(CRITICAL, "parse-error",
            "Part of the file could not be parsed, so it was not inspected; "
            "a viewer may still find content there", sample=p)

    # ---- name-token risks across every object, ObjStm contents included,
    # superseded definitions included, arrays and other non-dictionary
    # values included ------------------------------------------------------
    for obj in doc.all_versions():
        num = obj.num
        d = obj.value_bytes
        if not d:
            continue
        for m in _NAME_TOKEN.finditer(d):
            name = m.group(1).decode("latin-1")
            risk = NAME_RISKS.get(name)
            if risk:
                add(risk[0], name, risk[1], num)
        # /Subtype /Link is a clickable annotation; /S /Link is only a tagged
        # PDF structure element, which carries no action and no target.
        sm = re.search(rb"/Subtype[\x00\t\n\x0c\r ]*/Link\b", d)
        if sm:
            add(MEDIUM, "link-annotation",
                "Link annotation (clickable region)", num)

    # ---- external targets -------------------------------------------------
    net = []
    for u in sorted(extract_uris(doc)):
        m = re.match(r"(?i)([a-z][a-z0-9+.-]*):", u)
        if not m:
            # No scheme: a bare file name or a UNC path. A UNC path makes the
            # viewer authenticate to a remote host, which is worse than http.
            if u.startswith("\\\\") or u.startswith("//"):
                add(CRITICAL, "external-target",
                    "UNC path (viewer would reach out to a file server)",
                    sample=u)
            else:
                add(HIGH, "file-target",
                    "Reference to another file on disk", sample=u)
            net.append(u)
            continue
        scheme = m.group(1).lower()
        net.append(u)
        if scheme in ("file", "smb", "nfs"):
            add(CRITICAL, "external-target",
                "Reference to a remote or local file system", sample=u)
        elif scheme in ("http", "https", "ftp", "ftps"):
            add(HIGH, "external-target", "Reference a viewer may fetch", sample=u)
        elif scheme == "mailto":
            add(MEDIUM, "mailto-target", "mailto: link", sample=u)
        else:
            add(HIGH, "external-target", "Non-standard URI scheme", sample=u)

    # ---- metadata ---------------------------------------------------------
    if doc.trailer_info and doc.trailer_info in doc.objects:
        d = doc.objects[doc.trailer_info].dict_bytes
        try:
            items, _ = pdfcore.dict_items(d, 0)
            for ks, ke, vs, ve in items:
                key = d[ks + 1 : ke].decode("latin-1")
                val = decode_pdf_string(d[vs:ve])
                if val.strip():
                    add(INFO, "docinfo", "Document information entry",
                        sample="%s = %s" % (key, val[:120]))
        except pdfcore.PdfError:
            pass

    for num, obj in doc.objects.items():
        if obj.type_name() == "Metadata":
            body = obj.decoded_stream()
            if body:
                for u in sorted(set(re.findall(rb"https?://[^\s\"'<>)]+", body)))[:20]:
                    add(MEDIUM, "metadata-url", "URL inside the XMP metadata stream",
                        num, u.decode("latin-1"))

    # ---- structural anomalies --------------------------------------------
    if doc.encrypted:
        add(CRITICAL, "encrypted", "Document carries an /Encrypt dictionary")

    eofs = [m.start() for m in re.finditer(rb"%%EOF", data)]
    if len(eofs) > 1:
        add(MEDIUM, "incremental-updates",
            "%d %%%%EOF markers: the file has incremental updates, so earlier "
            "revisions of the content are still present" % len(eofs))
    if eofs:
        tail = data[eofs[-1] + 5 :].strip()
        if tail:
            add(HIGH, "trailing-data",
                "%d bytes appended after the final %%%%EOF" % len(tail))

    roots = [doc.trailer_root]
    if doc.trailer_info:
        roots.append(doc.trailer_info)
    reach = doc.reachable(roots)
    orphans = [
        n for n, o in doc.objects.items()
        if n not in reach and n not in doc.objstm_nums and o.type_name() != "XRef"
    ]
    if orphans:
        add(MEDIUM, "orphan-objects",
            "%d objects are not reachable from the document catalog; they are "
            "invisible on screen but still shipped in the file" % len(orphans))

    pages = sum(1 for o in doc.objects.values() if o.type_name() == "Page")

    # ---- visible text that still reads as a URL ---------------------------
    text_urls = []
    if run_text_check and shutil.which("pdftotext"):
        try:
            with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tf:
                tmp = tf.name
            subprocess.run(["pdftotext", "-q", path, tmp], check=False, timeout=120)
            txt = open(tmp, "r", errors="replace").read()
            os.unlink(tmp)
            text_urls = sorted(set(re.findall(r"https?://[^\s<>)\"]+", txt)))
            for u in text_urls[:20]:
                add(INFO, "visible-url",
                    "A URL is printed in the page text; sanitizing removes the "
                    "clickable action but cannot remove the words", sample=u)
        except Exception:
            pass

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.kind))
    return {
        "path": path,
        "size": len(data),
        "version": doc.header.decode("latin-1", "replace").strip(),
        "pages": pages,
        "objects": len(doc.objects),
        "objstms": len(doc.objstm_nums),
        "encrypted": doc.encrypted,
        "findings": findings,
        "uris": net,
    }


def verdict(result):
    sevs = {f.severity for f in result["findings"]}
    if CRITICAL in sevs:
        return "LIKELY BLOCKED", "critical active content or external file references"
    if HIGH in sevs:
        return "AT RISK", "external references or interactive machinery present"
    if MEDIUM in sevs:
        return "PROBABLY OK", "only minor structural or metadata issues"
    return "CLEAN", "nothing a guard is likely to object to"


def print_report(result, verbose=False):
    w = sys.stdout.write
    w("\n%s\n" % ("=" * 78))
    w("  %s\n" % os.path.basename(result["path"]))
    w("%s\n" % ("=" * 78))
    w("  %-14s %s\n" % ("version", result["version"]))
    w("  %-14s %s pages, %s objects, %s object streams, %.0f KB\n"
      % ("structure", result["pages"], result["objects"], result["objstms"],
         result["size"] / 1024.0))

    v, why = verdict(result)
    w("  %-14s %s  (%s)\n" % ("verdict", v, why))

    if not result["findings"]:
        w("\n  No findings.\n\n")
        return

    w("\n")
    current = None
    for f in result["findings"]:
        if f.severity != current:
            current = f.severity
            w("  --- %s %s\n" % (current, "-" * (70 - len(current))))
        count = (" x%d" % f.count_objs()) if f.count_objs() > 1 else ""
        w("  [%-8s] %-18s %s%s\n" % (f.severity, f.kind, f.detail, count))
        for s in f.sample[: (40 if verbose else 4)]:
            w("               -> %s\n" % s)
        if not verbose and len(f.sample) > 4:
            w("               -> ... and %d more\n" % (len(f.sample) - 4))
        if verbose and f.where:
            w("               objects: %s\n"
              % ", ".join(str(n) for n in sorted(set(f.where))[:30]))
    w("\n")


Finding.count_objs = lambda self: len(set(self.where))


# --------------------------------------------------------------------------
# cleaning
# --------------------------------------------------------------------------

# Keys removed outright, wherever they appear and however deeply nested.
UNCONDITIONAL_KEYS = {
    b"OpenAction", b"AA", b"JS", b"JavaScript", b"XFA", b"AcroForm",
    b"EmbeddedFiles", b"EF", b"Collection", b"Requirements", b"PieceInfo",
    b"Metadata", b"RichMediaContent", b"RichMediaSettings", b"RichMediaExecute",
    b"Sound", b"Movie", b"SetOCGState", b"Launch", b"URI", b"F", b"UF",
    b"DOS", b"Mac", b"Unix", b"Win",
}
# /F is overloaded: an integer /F in an annotation is a flags field, which is
# harmless. Only drop it when it carries a string (a file name).
OVERLOADED_KEYS = {b"F", b"UF"}

RISKY_ACTION_SUBTYPES = {
    b"URI", b"Launch", b"GoToR", b"GoToE", b"SubmitForm", b"ImportData",
    b"JavaScript", b"Movie", b"Sound", b"Rendition", b"Thread",
}
RISKY_ANNOT_SUBTYPES = {
    b"Link", b"Screen", b"Movie", b"Sound", b"RichMedia", b"FileAttachment",
    b"3D", b"Widget",
}


# Objects that hold the document together. A risky key inside one of these is
# edited out; the object itself is never deleted, or the file would collapse.
STRUCTURAL_TYPES = {
    "Catalog", "Pages", "Page", "Font", "FontDescriptor", "XObject",
    "ExtGState", "ColorSpace", "Encoding", "CMap", "Group", "Mask",
    "StructTreeRoot", "StructElem", "Outlines", "ObjStm", "XRef", "Metadata",
}


def is_poison(obj, strip_annots):
    """True if an object exists only to execute, fetch, or carry a payload.

    Deliberately narrow: it answers "is this object itself the hazard", not
    "does this object mention something hazardous". Objects that merely
    *contain* a risky key are repaired by key stripping instead.
    """
    d = obj.dict_bytes
    if not d:
        return False
    t = obj.type_name()
    if t in STRUCTURAL_TYPES:
        return False
    m = re.search(rb"/S[\x00\t\n\x0c\r ]*/([A-Za-z0-9]+)", d)
    if m and m.group(1) in RISKY_ACTION_SUBTYPES:
        return True
    if t in ("Filespec", "EmbeddedFile"):
        return True
    if t is None and b"/JS" in d:
        return True          # an untyped JavaScript action dictionary
    if strip_annots:
        m = re.search(rb"/Subtype[\x00\t\n\x0c\r ]*/([A-Za-z0-9]+)", d)
        if t == "Annot" or (m and m.group(1) in RISKY_ANNOT_SUBTYPES):
            return True
    return False


def surgical_clean(src, dst, strip_annots=True, scrub_metadata=True):
    """Rewrite the PDF without any of the constructs a guard objects to.

    Page content streams, fonts and images are copied through byte for byte,
    so the document renders exactly as it did before.
    """
    data = open(src, "rb").read()
    doc = pdfcore.Document(data)
    if doc.encrypted:
        raise SystemExit(
            "refusing to clean an encrypted PDF: decrypt it first "
            "(pdftk in.pdf input_pw PASS output dec.pdf)"
        )
    if doc.problems:
        # Surgical mode copies objects it has inspected; an object it could
        # not parse would go through unexamined. Ghostscript re-renders the
        # page instead, so it does not depend on this parser.
        raise SystemExit(
            "refusing a surgical clean: part of the file could not be parsed "
            "(%s). Use --mode raster (or --mode rebuild), which re-renders the "
            "pages instead of copying objects." % "; ".join(doc.problems[:3])
        )

    poison = {n for n, o in doc.objects.items() if is_poison(o, strip_annots)}
    # An /OBJR is a structure-tree back-pointer to an annotation. Once the
    # annotation goes, the back-pointer is an empty shell, so retire it too.
    for n, o in doc.objects.items():
        if o.type_name() != "OBJR":
            continue
        m = re.search(rb"/Obj[\x00\t\n\x0c\r ]*(\d+)[\x00\t\n\x0c\r ]+\d+"
                      rb"[\x00\t\n\x0c\r ]+R", o.dict_bytes)
        if m and int(m.group(1)) in poison:
            poison.add(n)
    poison.discard(doc.trailer_root)   # the catalog is never expendable

    keys = set(UNCONDITIONAL_KEYS)
    if strip_annots:
        keys.add(b"Annots")
    keys -= OVERLOADED_KEYS

    ref_re = re.compile(rb"^[\x00\t\n\x0c\r ]*(\d+)[\x00\t\n\x0c\r ]+\d+"
                        rb"[\x00\t\n\x0c\r ]+R[\x00\t\n\x0c\r ]*$")

    def drop_pred(key, value):
        # A file-name string under an overloaded key.
        if key in OVERLOADED_KEYS:
            v = value.lstrip()
            return v[:1] in (b"(", b"<") and not v.startswith(b"<<")
        m = ref_re.match(value)
        if m and int(m.group(1)) in poison:
            return True
        if value.lstrip().startswith(b"<<"):
            sm = re.search(rb"/S[\x00\t\n\x0c\r ]*/([A-Za-z0-9]+)", value)
            if sm and sm.group(1) in RISKY_ACTION_SUBTYPES:
                return True
        return False

    removed_total = {}
    bodies = {}
    for num, obj in doc.objects.items():
        if num in doc.objstm_nums:
            continue            # container is dissolved; its contents are kept
        if obj.type_name() == "XRef":
            continue            # a fresh xref table is generated on write
        if num in poison:
            continue
        body, removed = pdfcore.sanitize_object(obj, keys, drop_pred)
        for r in removed:
            removed_total[r] = removed_total.get(r, 0) + 1
        bodies[num] = body

    info_num = doc.trailer_info
    if scrub_metadata and info_num in bodies:
        del bodies[info_num]
        info_num = None

    # Drop anything the catalog can no longer reach, which is where the
    # detached annotations, actions and file specs end up.
    doc2_objects = {}
    for num, body in bodies.items():
        doc2_objects[num] = pdfcore.Obj(num, 0, body)
    probe = pdfcore.Document.__new__(pdfcore.Document)
    probe.objects = doc2_objects
    reach = probe.reachable([doc.trailer_root, info_num])
    dropped = [n for n in bodies if n not in reach]
    for n in dropped:
        del bodies[n]

    bodies, (root_num, info_num) = pdfcore.compact(
        bodies, doc.trailer_root, info_num)

    size = pdfcore.write_pdf(dst, doc.header, bodies, root_num, info_num)
    return {
        "removed_keys": removed_total,
        "poison_objects": len(poison),
        "gc_dropped": len(dropped),
        "out_size": size,
    }


def run_gs(args, label):
    if not shutil.which("gs"):
        raise SystemExit("ghostscript (gs) not found; use --mode surgical")
    proc = subprocess.run(["gs"] + args, capture_output=True, timeout=1800)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout.decode("utf-8", "replace"))
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit("%s failed (ghostscript exit %d)" % (label, proc.returncode))


def gs_rebuild(src, dst):
    """Re-emit the document through Ghostscript's pdfwrite device.

    Ghostscript interprets the page description and writes a brand new file,
    so anything that is not drawing instructions is gone by construction.
    """
    run_gs([
        "-q", "-dSAFER", "-dBATCH", "-dNOPAUSE",
        "-sDEVICE=pdfwrite",
        "-dPDFSETTINGS=/prepress",
        "-dPreserveAnnots=false",
        "-dAutoRotatePages=/None",
        "-dDetectDuplicateImages=true",
        "-dDownsampleColorImages=false",
        "-dDownsampleGrayImages=false",
        "-dDownsampleMonoImages=false",
        "-dColorConversionStrategy=/LeaveColorUnchanged",
        "-dOmitInfoDate=true", "-dOmitID=true", "-dOmitXMP=true",
        "-sOutputFile=" + dst, src,
    ], "rebuild")


def gs_raster(src, dst, dpi):
    """Flatten every page to a bitmap. Nothing structural survives."""
    run_gs([
        "-q", "-dSAFER", "-dBATCH", "-dNOPAUSE",
        "-sDEVICE=pdfimage24",
        "-r%d" % dpi,
        "-dDownScaleFactor=1",
        "-sOutputFile=" + dst, src,
    ], "raster")


def clean(path, out, mode, dpi, strip_annots, scrub_metadata, quiet=False):
    tmpdir = tempfile.mkdtemp(prefix="pdfguard.")
    try:
        if mode == "surgical":
            stage = path
        elif mode == "rebuild":
            stage = os.path.join(tmpdir, "gs.pdf")
            gs_rebuild(path, stage)
        elif mode == "raster":
            stage = os.path.join(tmpdir, "gs.pdf")
            gs_raster(path, stage, dpi)
        else:
            raise SystemExit("unknown mode %r" % mode)

        stats = surgical_clean(stage, out, strip_annots, scrub_metadata)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    if not quiet:
        w = sys.stdout.write
        w("\n  mode           %s%s\n" % (mode, " @ %d dpi" % dpi if mode == "raster" else ""))
        w("  wrote          %s (%.0f KB)\n" % (out, stats["out_size"] / 1024.0))
        w("  detached       %d active/external objects\n" % stats["poison_objects"])
        w("  gc removed     %d now-unreachable objects\n" % stats["gc_dropped"])
        if stats["removed_keys"]:
            pairs = sorted(stats["removed_keys"].items(), key=lambda kv: -kv[1])
            w("  stripped keys  %s\n"
              % ", ".join("%s(%d)" % (k, v) for k, v in pairs))
    return stats


def compare(before, after):
    w = sys.stdout.write
    w("\n  %-22s %-28s %s\n" % ("", "BEFORE", "AFTER"))
    w("  %-22s %-28s %s\n" % ("-" * 22, "-" * 28, "-" * 28))
    bv, _ = verdict(before)
    av, _ = verdict(after)
    rows = [
        ("verdict", bv, av),
        ("pages", before["pages"], after["pages"]),
        ("objects", before["objects"], after["objects"]),
        ("object streams", before["objstms"], after["objstms"]),
        ("external targets", len(before["uris"]), len(after["uris"])),
        ("size", "%.0f KB" % (before["size"] / 1024.0),
         "%.0f KB" % (after["size"] / 1024.0)),
    ]
    for sev in (CRITICAL, HIGH, MEDIUM):
        rows.append((
            "%s findings" % sev.lower(),
            sum(1 for f in before["findings"] if f.severity == sev),
            sum(1 for f in after["findings"] if f.severity == sev),
        ))
    for name, b, a in rows:
        w("  %-22s %-28s %s\n" % (name, b, a))
    w("\n")
    if after["pages"] != before["pages"]:
        w("  WARNING: page count changed.\n\n")


VERSION = "1.0"
EXIT_OK, EXIT_ERROR, EXIT_FINDINGS = 0, 1, 2

FAIL_LEVELS = {
    "critical": (CRITICAL,),
    "high": (CRITICAL, HIGH),
    "medium": (CRITICAL, HIGH, MEDIUM),
    "any": (CRITICAL, HIGH, MEDIUM, INFO),
    "never": (),
}


def die(msg):
    sys.stderr.write("pdfguard: error: %s\n" % msg)
    raise SystemExit(EXIT_ERROR)


def check_input(path):
    if not os.path.exists(path):
        die("no such file: %s" % path)
    if os.path.isdir(path):
        die("%s is a directory, not a PDF" % path)
    if not os.access(path, os.R_OK):
        die("cannot read %s (permission denied)" % path)
    if os.path.getsize(path) == 0:
        die("%s is empty" % path)
    with open(path, "rb") as fh:
        head = fh.read(1024)
    if b"%PDF-" not in head:
        die("%s does not look like a PDF: no %%PDF- header in the first 1 KB.\n"
            "       If this is a Word file, use docxguard.py instead." % path)


def check_output(out, src, force):
    if os.path.abspath(out) == os.path.abspath(src):
        die("refusing to overwrite the input file; choose a different -o")
    parent = os.path.dirname(os.path.abspath(out))
    if not os.path.isdir(parent):
        die("output directory does not exist: %s" % parent)
    if not os.access(parent, os.W_OK):
        die("cannot write to %s (permission denied)" % parent)
    if os.path.exists(out) and not force:
        die("%s already exists; pass --force to overwrite" % out)


def safe_scan(path):
    try:
        return scan(path)
    except pdfcore.PdfError as e:
        die("could not parse %s: %s" % (path, e))
    except (OSError, IOError) as e:
        die("could not read %s: %s" % (path, e))
    except RecursionError:
        die("%s is nested too deeply to parse safely" % path)


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="pdfguard",
        description="Find and remove the parts of a PDF that make a "
                    "cross-domain guard say no.",
        epilog="exit codes: 0 = nothing to report, 1 = error, "
               "2 = findings at or above the --fail-on level")
    p.add_argument("--version", action="version",
                   version="pdfguard " + VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="report risky constructs")
    s.add_argument("pdf")
    s.add_argument("--json", action="store_true",
                   help="emit machine-readable output instead of a report")
    s.add_argument("-v", "--verbose", action="store_true",
                   help="show every sample and the object numbers")
    s.add_argument("--fail-on", default="high", choices=sorted(FAIL_LEVELS),
                   help="lowest severity that sets exit status 2 "
                        "(default: high)")

    c = sub.add_parser("clean", help="write a sanitized copy")
    c.add_argument("pdf")
    c.add_argument("-o", "--output")
    c.add_argument("--mode", default="surgical",
                   choices=["surgical", "rebuild", "raster"],
                   help="surgical: edit the object graph, pixel-identical "
                        "output (default). rebuild: re-emit through "
                        "Ghostscript, drops tagged-PDF accessibility. "
                        "raster: flatten pages to images, drops all text.")
    c.add_argument("--dpi", type=int, default=200, help="raster mode only")
    c.add_argument("--keep-annots", action="store_true",
                   help="keep annotations, removing only their actions")
    c.add_argument("--keep-metadata", action="store_true",
                   help="keep the document information dictionary")
    c.add_argument("--no-verify", action="store_true",
                   help="skip the before/after rescan")
    c.add_argument("--force", action="store_true",
                   help="overwrite the output file if it already exists")
    c.add_argument("-q", "--quiet", action="store_true",
                   help="suppress progress output; findings still set the "
                        "exit status")
    c.add_argument("--json", action="store_true",
                   help="emit a machine-readable summary of the result")

    a = p.parse_args(argv)
    check_input(a.pdf)

    if a.cmd == "scan":
        result = safe_scan(a.pdf)
        if a.json:
            print(json.dumps({
                "path": result["path"], "pages": result["pages"],
                "objects": result["objects"], "version": result["version"],
                "encrypted": result["encrypted"],
                "verdict": verdict(result)[0],
                "uris": result["uris"],
                "findings": [f.as_dict() for f in result["findings"]],
            }, indent=2))
        else:
            print_report(result, a.verbose)
        trip = FAIL_LEVELS[a.fail_on]
        hit = any(f.severity in trip for f in result["findings"])
        return EXIT_FINDINGS if hit else EXIT_OK

    out = a.output
    if not out:
        base, ext = os.path.splitext(a.pdf)
        out = "%s.clean%s" % (base, ext or ".pdf")
    check_output(out, a.pdf, a.force)

    if a.dpi < 36 or a.dpi > 1200:
        die("--dpi %d is out of the sensible range 36-1200" % a.dpi)

    before = None if a.no_verify else safe_scan(a.pdf)
    if before and before["encrypted"]:
        die("%s is encrypted; decrypt it first, for example\n"
            "       pdftk %s input_pw PASSWORD output decrypted.pdf"
            % (a.pdf, a.pdf))

    try:
        clean(a.pdf, out, a.mode, a.dpi, not a.keep_annots,
              not a.keep_metadata, quiet=a.quiet or a.json)
    except pdfcore.PdfError as e:
        die("could not rewrite %s: %s" % (a.pdf, e))
    except (OSError, IOError) as e:
        die("could not write %s: %s" % (out, e))

    if a.no_verify:
        if a.json:
            print(json.dumps({"output": out, "verified": False}, indent=2))
        return EXIT_OK

    after = safe_scan(out)
    residual = [f for f in after["findings"] if f.severity in (CRITICAL, HIGH)]

    if a.json:
        print(json.dumps({
            "input": a.pdf, "output": out, "mode": a.mode,
            "verdict_before": verdict(before)[0],
            "verdict_after": verdict(after)[0],
            "pages_before": before["pages"], "pages_after": after["pages"],
            "uris_before": before["uris"], "uris_after": after["uris"],
            "residual": [f.as_dict() for f in residual],
        }, indent=2))
        return EXIT_FINDINGS if residual else EXIT_OK

    if not a.quiet:
        compare(before, after)
        if residual:
            print("  Residual high-severity findings in the output:")
            for f in residual:
                print("    [%s] %s: %s" % (f.severity, f.kind, f.detail))
                for smp in f.sample[:5]:
                    print("        -> %s" % smp)
            print()
        else:
            print("  No critical or high findings remain in the output.\n")
    return EXIT_FINDINGS if residual else EXIT_OK


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
