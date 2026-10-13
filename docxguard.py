#!/usr/bin/env python3
"""docxguard -- inspect an OOXML document (.docx/.xlsx/.pptx) for constructs a
cross-domain guard is likely to block, and produce a sanitized copy.

    docxguard.py scan  FILE.docx [--json] [--verbose]
    docxguard.py clean FILE.docx [-o OUT.docx]

An OOXML file is a zip of XML parts. Anything that reaches the network does so
through one of three mechanisms, and all three are checked here:

  * a relationship marked TargetMode="External"
  * a field code (HYPERLINK, INCLUDEPICTURE, DDEAUTO, ...)
  * a setting such as an attached template or a mail-merge data source

Standard library only.
"""

import argparse
import json
import os
import re
import shutil
import sys
import zipfile

CRITICAL, HIGH, MEDIUM, INFO = "CRITICAL", "HIGH", "MEDIUM", "INFO"
SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3}

REL_RISK = {
    "attachedTemplate": (CRITICAL, "Remote template, fetched when the file opens"),
    "oleObject": (CRITICAL, "Linked OLE object"),
    "image": (CRITICAL, "Remotely hosted image, fetched when the file opens"),
    "frame": (CRITICAL, "External frame / subdocument"),
    "subDocument": (CRITICAL, "External subdocument"),
    "externalLink": (CRITICAL, "External workbook link"),
    "externalLinkPath": (CRITICAL, "External workbook path"),
    "audio": (HIGH, "External audio"),
    "video": (HIGH, "External video"),
    "hyperlink": (HIGH, "External hyperlink"),
    "package": (HIGH, "External package"),
}

FIELD_RISK = {
    "DDEAUTO": (CRITICAL, "DDE auto-execute field (runs a command)"),
    "DDE": (CRITICAL, "DDE field (runs a command)"),
    "INCLUDEPICTURE": (CRITICAL, "Pulls an image from a path or URL"),
    "INCLUDETEXT": (CRITICAL, "Pulls text from another file"),
    "LINK": (CRITICAL, "OLE link to another document"),
    "IMPORT": (CRITICAL, "Imports an external file"),
    "MACROBUTTON": (HIGH, "Runs a macro when clicked"),
    "GOTOBUTTON": (MEDIUM, "Jump button"),
    "HYPERLINK": (HIGH, "Hyperlink field"),
    "AUTOTEXT": (MEDIUM, "AutoText insertion"),
    "FILENAME": (INFO, "Inserts the file's own path"),
    "USERNAME": (INFO, "Inserts the editing user's name"),
}

BINARY_RISK = [
    (re.compile(r"vbaProject\.bin$|vbaData\.xml$"),
     CRITICAL, "VBA macro project"),
    (re.compile(r"^word/activeX/|^xl/activeX/|^ppt/activeX/"),
     CRITICAL, "ActiveX control"),
    (re.compile(r"/embeddings/"),
     CRITICAL, "Embedded OLE object or attached file"),
    (re.compile(r"\.(emf|wmf)$", re.I),
     MEDIUM, "EMF/WMF metafile (a format many guards reject outright)"),
    (re.compile(r"\.(exe|dll|scr|bat|cmd|ps1|js|jar|vbs)$", re.I),
     CRITICAL, "Executable or script file inside the package"),
]

SETTINGS_RISK = {
    "attachedTemplate": (CRITICAL, "Attached template (fetched on open)"),
    "linkStyles": (HIGH, "Styles are re-read from the template on open"),
    "mailMerge": (CRITICAL, "Mail merge, which carries a data source"),
    "dataSource": (CRITICAL, "Mail-merge data source"),
    "documentProtection": (INFO, "Document protection is set"),
}

XML_PART = re.compile(r"\.(xml|rels)$", re.I)


class Finding:
    def __init__(self, severity, kind, detail):
        self.severity = severity
        self.kind = kind
        self.detail = detail
        self.sample = []

    def as_dict(self):
        return {"severity": self.severity, "kind": self.kind,
                "detail": self.detail, "samples": self.sample}


def external_rels(z):
    """Every TargetMode="External" relationship, as (part, id, type, target)."""
    out = []
    for name in z.namelist():
        if not name.endswith(".rels"):
            continue
        try:
            xml = z.read(name).decode("utf-8", "replace")
        except Exception:
            continue
        for m in re.finditer(r"<Relationship\b[^>]*/?>", xml):
            tag = m.group(0)
            if 'TargetMode="External"' not in tag:
                continue
            rid = re.search(r'Id="([^"]+)"', tag)
            typ = re.search(r'Type="[^"]*/([^"/]+)"', tag)
            tgt = re.search(r'Target="([^"]*)"', tag)
            out.append((name,
                        rid.group(1) if rid else "?",
                        typ.group(1) if typ else "?",
                        tgt.group(1) if tgt else ""))
    return out


def scan(path):
    findings = []
    by_kind = {}

    def add(sev, kind, detail, sample=None):
        f = by_kind.get(kind)
        if f is None:
            f = Finding(sev, kind, detail)
            by_kind[kind] = f
            findings.append(f)
        if sample and sample not in f.sample:
            f.sample.append(sample)

    z = zipfile.ZipFile(path)
    names = z.namelist()

    # -- zip hygiene -------------------------------------------------------
    for n in names:
        if n.startswith("/") or ".." in n.split("/"):
            add(CRITICAL, "zip-path-traversal",
                "Entry name escapes the archive root", n)
    for pattern, sev, detail in BINARY_RISK:
        for n in names:
            if pattern.search(n):
                add(sev, "part:" + detail.split()[0].lower(), detail,
                    "%s (%d bytes)" % (n, z.getinfo(n).file_size))

    # -- relationships that leave the document -----------------------------
    for part, rid, typ, target in external_rels(z):
        sev, detail = REL_RISK.get(typ, (HIGH, "External relationship (%s)" % typ))
        kind = "rel:" + typ
        if target.lower().startswith("mailto:"):
            sev, detail, kind = MEDIUM, "External mailto: link", "rel:mailto"
        add(sev, kind, detail, target[:150])

    # -- field codes --------------------------------------------------------
    for n in names:
        if not n.endswith(".xml"):
            continue
        try:
            xml = z.read(n).decode("utf-8", "replace")
        except Exception:
            continue
        for m in re.finditer(r"<w:instrText[^>]*>([^<]*)</w:instrText>", xml):
            instr = m.group(1).strip()
            kw = instr.split(None, 1)[0].upper() if instr else ""
            if kw in FIELD_RISK:
                sev, detail = FIELD_RISK[kw]
                add(sev, "field:" + kw, detail, instr[:150])
        for m in re.finditer(r"<w:fldSimple[^>]*w:instr=\"([^\"]*)\"", xml):
            instr = m.group(1).strip()
            kw = instr.split(None, 1)[0].upper() if instr else ""
            if kw in FIELD_RISK:
                sev, detail = FIELD_RISK[kw]
                add(sev, "field:" + kw, detail, instr[:150])
        if "altChunk" in xml:
            add(HIGH, "altChunk", "Embedded external content chunk", n)

    # -- settings ----------------------------------------------------------
    for n in names:
        if not re.search(r"(settings|webSettings)\.xml$", n):
            continue
        xml = z.read(n).decode("utf-8", "replace")
        for key, (sev, detail) in SETTINGS_RISK.items():
            if re.search(r"<w:%s\b" % key, xml):
                add(sev, "setting:" + key, detail, n)

    # -- review residue, which leaks internal deliberation ------------------
    for n in names:
        if not n.endswith(".xml"):
            continue
        xml = z.read(n).decode("utf-8", "replace")
        if re.search(r"<w:(ins|del)\b", xml):
            add(HIGH, "tracked-changes",
                "Tracked insertions/deletions are still in the file", n)
        if re.search(r"<w:commentRangeStart\b", xml) or n.endswith("comments.xml"):
            add(HIGH, "comments", "Reviewer comments are still in the file", n)

    # -- any URL in any XML part -------------------------------------------
    urls = set()
    for n in names:
        if not XML_PART.search(n):
            continue
        xml = z.read(n).decode("utf-8", "replace")
        for u in re.findall(r"https?://[^\s\"'<>)]+", xml):
            if "schemas.openxmlformats.org" in u or "schemas.microsoft.com" in u:
                continue
            if "w3.org" in u or "purl.org" in u or "openoffice.org" in u:
                continue
            urls.add(u)
    for u in sorted(urls):
        add(MEDIUM, "url-in-xml", "URL present in a document part", u[:150])

    # -- metadata ----------------------------------------------------------
    for n in ("docProps/core.xml", "docProps/app.xml"):
        if n not in names:
            continue
        xml = z.read(n).decode("utf-8", "replace")
        for m in re.finditer(r"<(?:dcterms|dc|cp):([A-Za-z]+)[^>]*>([^<]+)<", xml):
            if m.group(1) == "coreProperties" or not m.group(2).strip():
                continue
            add(INFO, "metadata", "Document property", "%s = %s"
                % (m.group(1), m.group(2).strip()[:100]))
        for tag in ("Company", "Manager", "Template", "LastModifiedBy"):
            mm = re.search(r"<%s>([^<]*)</%s>" % (tag, tag), xml)
            if mm and mm.group(1).strip():
                add(INFO, "metadata", "Document property",
                    "%s = %s" % (tag, mm.group(1)[:100]))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.kind))
    size = os.path.getsize(path)
    return {"path": path, "size": size, "parts": len(names),
            "findings": findings}


def verdict(result):
    sevs = {f.severity for f in result["findings"]}
    if CRITICAL in sevs:
        return "LIKELY BLOCKED", "active content or external fetch on open"
    if HIGH in sevs:
        return "AT RISK", "external links, review residue or form machinery"
    if MEDIUM in sevs:
        return "PROBABLY OK", "only minor issues"
    return "CLEAN", "nothing a guard is likely to object to"


def print_report(result, verbose=False):
    w = sys.stdout.write
    w("\n%s\n  %s\n%s\n" % ("=" * 78, os.path.basename(result["path"]), "=" * 78))
    w("  %-14s %d parts, %.0f KB\n"
      % ("structure", result["parts"], result["size"] / 1024.0))
    v, why = verdict(result)
    w("  %-14s %s  (%s)\n\n" % ("verdict", v, why))
    if not result["findings"]:
        w("  No findings.\n\n")
        return
    current = None
    for f in result["findings"]:
        if f.severity != current:
            current = f.severity
            w("  --- %s %s\n" % (current, "-" * (70 - len(current))))
        n = len(f.sample)
        w("  [%-8s] %-22s %s%s\n"
          % (f.severity, f.kind, f.detail, " x%d" % n if n > 1 else ""))
        for s in f.sample[: (40 if verbose else 4)]:
            w("               -> %s\n" % s)
        if not verbose and n > 4:
            w("               -> ... and %d more\n" % (n - 4))
    w("\n")


# --------------------------------------------------------------------------
# cleaning
# --------------------------------------------------------------------------

DROP_PART = re.compile(
    r"vbaProject\.bin$|vbaData\.xml$|/activeX/|/embeddings/|"
    r"docProps/thumbnail\.(emf|wmf|jpeg|jpg|png)$|"
    r"\.(exe|dll|scr|bat|cmd|ps1|vbs|jar)$|"
    r"word/(comments|commentsExtended|commentsIds|people)\.xml$", re.I)

# Relationship types whose target part is removed along with the relationship.
DROP_REL_TYPES = {
    "aFChunk", "vbaProject", "control", "package", "oleObject",
    "attachedTemplate", "comments", "commentsExtended", "commentsIds",
    "people", "thumbnail",
}

# Revision and comment markup. 'drop' discards the element and everything in
# it; 'unwrap' keeps the content and removes only the surrounding tag. The
# pairing below is what "accept all changes" means: insertions stay, deletions
# go, and the formatting-revision records are discarded.
REVISION_ELEMENTS = [
    ("ins", "unwrap"), ("moveTo", "unwrap"),
    ("del", "drop"), ("moveFrom", "drop"),
    ("rPrChange", "drop"), ("pPrChange", "drop"), ("sectPrChange", "drop"),
    ("tblPrChange", "drop"), ("trPrChange", "drop"), ("tcPrChange", "drop"),
    ("tblGridChange", "drop"), ("numberingChange", "drop"),
    ("moveFromRangeStart", "drop"), ("moveFromRangeEnd", "drop"),
    ("moveToRangeStart", "drop"), ("moveToRangeEnd", "drop"),
    ("customXmlInsRangeStart", "drop"), ("customXmlDelRangeStart", "drop"),
]

COMMENT_ELEMENTS = [
    ("commentRangeStart", "drop"), ("commentRangeEnd", "drop"),
    ("commentReference", "drop"),
]

ALTCHUNK_ELEMENTS = [("altChunk", "drop")]


def transform_element(xml, tag, mode, ns="w"):
    """Remove a WordprocessingML element, or unwrap it keeping its content.

    Handles self-closing tags and same-tag nesting (a <w:del> inside a
    <w:ins> is normal in a document that has been edited twice).
    """
    open_re = re.compile(r"<%s:%s(\s[^>]*?)?(/?)>" % (ns, tag))
    close_tag = "</%s:%s>" % (ns, tag)
    for _ in range(10):                      # re-run until the text settles
        out = []
        i = 0
        changed = False
        while True:
            m = open_re.search(xml, i)
            if not m:
                out.append(xml[i:])
                break
            out.append(xml[i:m.start()])
            changed = True
            if m.group(2) == "/":            # self-closing: nothing to keep
                i = m.end()
                continue
            depth, j = 1, m.end()
            while depth > 0:
                nxt_open = open_re.search(xml, j)
                nxt_close = xml.find(close_tag, j)
                if nxt_close < 0:
                    break
                if (nxt_open and nxt_open.start() < nxt_close
                        and nxt_open.group(2) != "/"):
                    depth += 1
                    j = nxt_open.end()
                else:
                    depth -= 1
                    j = nxt_close + len(close_tag)
            if mode == "unwrap":
                out.append(xml[m.end():j - len(close_tag)])
            i = j
        xml = "".join(out)
        if not changed:
            break
    return xml


def count_elements(xml, specs, ns="w"):
    return sum(len(re.findall(r"<%s:%s[\s/>]" % (ns, t), xml)) for t, _ in specs)


def apply_transforms(xml, specs):
    for tag, mode in specs:
        xml = transform_element(xml, tag, mode)
    return xml

EMPTY_CORE = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
    '<cp:coreProperties '
    'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/'
    'core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" '
    'xmlns:dcterms="http://purl.org/dc/terms/" '
    'xmlns:dcmitype="http://purl.org/dc/dcmitype/" '
    'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
    '<dc:title></dc:title><dc:creator></dc:creator>'
    '<cp:lastModifiedBy></cp:lastModifiedBy><cp:revision>1</cp:revision>'
    '</cp:coreProperties>')


def unwrap_hyperlinks(xml, external_ids):
    """Delete <w:hyperlink> wrappers that point outside, keeping their text.

    Internal hyperlinks (a w:anchor into the table of contents) are left
    alone, so navigation inside the document still works.
    """
    out = []
    i = 0
    n = len(xml)
    while True:
        j = xml.find("<w:hyperlink", i)
        if j < 0:
            out.append(xml[i:])
            break
        gt = xml.find(">", j)
        if gt < 0:
            out.append(xml[i:])
            break
        tag = xml[j:gt + 1]
        rid = re.search(r'r:id="([^"]+)"', tag)
        is_external = bool(rid and rid.group(1) in external_ids)
        out.append(xml[i:j])
        if not is_external:
            out.append(tag)
            i = gt + 1
            continue
        if tag.endswith("/>"):
            i = gt + 1                      # self-closing: drop it entirely
            continue
        close = xml.find("</w:hyperlink>", gt)
        if close < 0:
            out.append(tag)
            i = gt + 1
            continue
        out.append(xml[gt + 1:close])       # keep the runs, drop the wrapper
        i = close + len("</w:hyperlink>")
    return "".join(out)


def neutralize_fields(xml):
    """Blank out the instruction of any field that reaches outside.

    The field's cached result -- the text the reader actually sees -- lives in
    separate runs and is left untouched.
    """
    risky = tuple(k for k, (s, _) in FIELD_RISK.items()
                  if s in (CRITICAL, HIGH))

    def fix_instr(m):
        body = m.group(2).strip().upper()
        if body.startswith(risky):
            return m.group(1) + "</w:instrText>"
        return m.group(0)

    xml = re.sub(r"(<w:instrText[^>]*>)([^<]*)</w:instrText>", fix_instr, xml)

    def fix_simple(m):
        if m.group(2).strip().upper().startswith(risky):
            return m.group(1) + 'w:instr=""'
        return m.group(0)

    return re.sub(r"(<w:fldSimple[^>]*?)w:instr=\"([^\"]*)\"", fix_simple, xml)


def clean(path, out, quiet=False):
    zin = zipfile.ZipFile(path)
    names = zin.namelist()

    ext = external_rels(zin)
    external_ids = {rid for _part, rid, _t, _tg in ext}

    unsafe = [n for n in names
              if n.startswith("/") or ".." in n.replace("\\", "/").split("/")]
    dropped_set = set(n for n in names if DROP_PART.search(n)) | set(unsafe)

    # A relationship of a dangerous type takes its target part with it.
    dead_ids = set()
    for name in names:
        if not name.endswith(".rels"):
            continue
        base = os.path.dirname(os.path.dirname(name))
        xml = zin.read(name).decode("utf-8", "replace")
        for m in re.finditer(r"<Relationship\b[^>]*/?>", xml):
            tag = m.group(0)
            tgt = re.search(r'Target="([^"]*)"', tag)
            rid = re.search(r'Id="([^"]+)"', tag)
            typ = re.search(r'Type="[^"]*/([^"/]+)"', tag)
            if not rid:
                continue
            if 'TargetMode="External"' in tag:
                continue
            if typ and typ.group(1) in DROP_REL_TYPES and tgt:
                dead_ids.add(rid.group(1))
                dropped_set.add(os.path.normpath(
                    os.path.join(base, tgt.group(1))).replace("\\", "/"))

    # Second pass, now that the full set of doomed parts is known.
    for name in names:
        if not name.endswith(".rels"):
            continue
        base = os.path.dirname(os.path.dirname(name))
        xml = zin.read(name).decode("utf-8", "replace")
        for m in re.finditer(r"<Relationship\b[^>]*/?>", xml):
            tag = m.group(0)
            if 'TargetMode="External"' in tag:
                continue
            tgt = re.search(r'Target="([^"]*)"', tag)
            rid = re.search(r'Id="([^"]+)"', tag)
            if not tgt or not rid:
                continue
            resolved = os.path.normpath(
                os.path.join(base, tgt.group(1))).replace("\\", "/")
            if resolved in dropped_set:
                dead_ids.add(rid.group(1))

    dropped_parts = [n for n in names if n in dropped_set]
    stats = {"external_rels": len(ext), "dropped_parts": len(dropped_parts),
             "hyperlinks_unwrapped": 0, "fields_neutralized": 0,
             "revisions_accepted": 0, "comments_removed": 0,
             "altchunks_removed": 0, "unsafe_names": len(unsafe)}

    zout = zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED)
    for info in zin.infolist():
        name = info.filename
        if name in dropped_set:
            continue
        data = zin.read(name)

        if name == "docProps/core.xml":
            zout.writestr(name, EMPTY_CORE)
            continue
        if name == "docProps/app.xml":
            xml = data.decode("utf-8", "replace")
            for tag in ("Company", "Manager", "Template", "LastModifiedBy",
                        "HyperlinkBase"):
                xml = re.sub(r"<%s>[^<]*</%s>" % (tag, tag),
                             "<%s></%s>" % (tag, tag), xml)
            xml = re.sub(r"<TitlesOfParts>.*?</TitlesOfParts>", "", xml,
                         flags=re.S)
            xml = re.sub(r"<HeadingPairs>.*?</HeadingPairs>", "", xml,
                         flags=re.S)
            zout.writestr(name, xml)
            continue

        if name.endswith(".rels"):
            xml = data.decode("utf-8", "replace")
            def drop_rel(m):
                tag = m.group(0)
                rid = re.search(r'Id="([^"]+)"', tag)
                if 'TargetMode="External"' in tag:
                    return ""
                if rid and rid.group(1) in dead_ids:
                    return ""
                return tag
            zout.writestr(name, re.sub(r"<Relationship\b[^>]*/?>", drop_rel, xml))
            continue

        if name == "[Content_Types].xml":
            xml = data.decode("utf-8", "replace")
            for part in dropped_parts:
                xml = re.sub(
                    r'<Override\s+PartName="/%s"[^>]*/>' % re.escape(part),
                    "", xml)
            # Drop Default declarations for extensions no longer in the
            # package, so a scanner cannot match on a stale "vbaProject".
            surviving_exts = {os.path.splitext(n)[1].lstrip(".").lower()
                              for n in names if n not in dropped_set}

            def drop_default(m):
                ext = re.search(r'Extension="([^"]*)"', m.group(0))
                if ext and ext.group(1).lower() not in surviving_exts:
                    return ""
                return m.group(0)

            xml = re.sub(r"<Default\b[^>]*/>", drop_default, xml)
            zout.writestr(name, xml)
            continue

        if re.search(r"(settings)\.xml$", name):
            xml = data.decode("utf-8", "replace")
            for key in ("attachedTemplate", "linkStyles", "mailMerge"):
                xml = re.sub(r"<w:%s\b[^>]*/>" % key, "", xml)
                xml = re.sub(r"<w:%s\b.*?</w:%s>" % (key, key), "", xml,
                             flags=re.S)
            zout.writestr(name, xml)
            continue

        if name.endswith(".xml") and b"<w:" in data:
            xml = data.decode("utf-8", "replace")
            before_links = xml.count("<w:hyperlink")
            xml = unwrap_hyperlinks(xml, external_ids)
            stats["hyperlinks_unwrapped"] += before_links - xml.count("<w:hyperlink")
            before_f = len(re.findall(r"<w:instrText[^>]*>[^<]", xml))
            xml = neutralize_fields(xml)
            stats["fields_neutralized"] += (
                before_f - len(re.findall(r"<w:instrText[^>]*>[^<]", xml)))

            stats["revisions_accepted"] += count_elements(xml, REVISION_ELEMENTS)
            xml = apply_transforms(xml, REVISION_ELEMENTS)
            stats["comments_removed"] += count_elements(xml, COMMENT_ELEMENTS)
            xml = apply_transforms(xml, COMMENT_ELEMENTS)
            stats["altchunks_removed"] += count_elements(xml, ALTCHUNK_ELEMENTS)
            xml = apply_transforms(xml, ALTCHUNK_ELEMENTS)
            # <w:delText> only ever appears inside a deletion that has just
            # been discarded; any stragglers become ordinary text.
            xml = xml.replace("<w:delText", "<w:t").replace("</w:delText>", "</w:t>")
            zout.writestr(name, xml)
            continue

        zout.writestr(info, data)
    zout.close()

    if not quiet:
        w = sys.stdout.write
        w("\n  wrote          %s (%.0f KB)\n" % (out, os.path.getsize(out) / 1024.0))
        w("  external rels  %d removed\n" % stats["external_rels"])
        w("  hyperlinks     %d unwrapped (display text kept)\n"
          % stats["hyperlinks_unwrapped"])
        w("  field codes    %d neutralized\n" % stats["fields_neutralized"])
        w("  revisions      %d accepted (insertions kept, deletions discarded)\n"
          % stats["revisions_accepted"])
        w("  comments       %d markers removed\n" % stats["comments_removed"])
        w("  altChunks      %d removed\n" % stats["altchunks_removed"])
        if stats["unsafe_names"]:
            w("  unsafe names   %d entries escaping the archive root removed\n"
              % stats["unsafe_names"])
        w("  parts dropped  %d%s\n" % (
            stats["dropped_parts"],
            " (%s)" % ", ".join(dropped_parts) if dropped_parts else ""))
    return stats


def compare(before, after):
    w = sys.stdout.write
    w("\n  %-22s %-28s %s\n" % ("", "BEFORE", "AFTER"))
    w("  %-22s %-28s %s\n" % ("-" * 22, "-" * 28, "-" * 28))
    w("  %-22s %-28s %s\n" % ("verdict", verdict(before)[0], verdict(after)[0]))
    for sev in (CRITICAL, HIGH, MEDIUM):
        w("  %-22s %-28s %s\n" % (
            "%s findings" % sev.lower(),
            sum(1 for f in before["findings"] if f.severity == sev),
            sum(1 for f in after["findings"] if f.severity == sev)))
    w("  %-22s %-28s %s\n" % (
        "size", "%.0f KB" % (before["size"] / 1024.0),
        "%.0f KB" % (after["size"] / 1024.0)))
    w("\n")


VERSION = "1.0"
EXIT_OK, EXIT_ERROR, EXIT_FINDINGS = 0, 1, 2

FAIL_LEVELS = {
    "critical": (CRITICAL,),
    "high": (CRITICAL, HIGH),
    "medium": (CRITICAL, HIGH, MEDIUM),
    "any": (CRITICAL, HIGH, MEDIUM, INFO),
    "never": (),
}

OOXML_EXTS = (".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".dotx",
              ".dotm", ".xltx", ".potx")


def die(msg):
    sys.stderr.write("docxguard: error: %s\n" % msg)
    raise SystemExit(EXIT_ERROR)


def check_input(path):
    if not os.path.exists(path):
        die("no such file: %s" % path)
    if os.path.isdir(path):
        die("%s is a directory, not an OOXML file" % path)
    if not os.access(path, os.R_OK):
        die("cannot read %s (permission denied)" % path)
    if os.path.getsize(path) == 0:
        die("%s is empty" % path)
    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic[:2] == b"%P":
        die("%s looks like a PDF; use pdfguard.py instead" % path)
    if magic[:2] == b"\xd0\xcf":
        die("%s is a legacy OLE2 Office file (.doc/.xls/.ppt), not OOXML.\n"
            "       Re-save it as .docx first; the old binary format cannot "
            "be sanitized safely." % path)
    if magic[:2] != b"PK":
        die("%s is not a zip archive, so it is not an OOXML file" % path)
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile as e:
        die("%s is a corrupt zip archive: %s" % (path, e))
    names = z.namelist()
    if "[Content_Types].xml" not in names:
        die("%s has no [Content_Types].xml, so it is not a valid OOXML "
            "package" % path)
    for info in z.infolist():
        if info.flag_bits & 0x1:
            die("%s is password protected; remove the password first" % path)
    if not os.path.splitext(path)[1].lower() in OOXML_EXTS:
        sys.stderr.write(
            "docxguard: warning: %s has an unexpected extension; "
            "continuing anyway\n" % path)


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
    except zipfile.BadZipFile as e:
        die("could not read %s: %s" % (path, e))
    except (OSError, IOError) as e:
        die("could not read %s: %s" % (path, e))


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="docxguard",
        description="Find and remove the parts of an OOXML file that make a "
                    "cross-domain guard say no.",
        epilog="exit codes: 0 = nothing to report, 1 = error, "
               "2 = findings at or above the --fail-on level")
    p.add_argument("--version", action="version",
                   version="docxguard " + VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="report risky constructs")
    s.add_argument("doc")
    s.add_argument("--json", action="store_true",
                   help="emit machine-readable output instead of a report")
    s.add_argument("-v", "--verbose", action="store_true",
                   help="show every sample rather than the first four")
    s.add_argument("--fail-on", default="high", choices=sorted(FAIL_LEVELS),
                   help="lowest severity that sets exit status 2 "
                        "(default: high)")

    c = sub.add_parser("clean", help="write a sanitized copy")
    c.add_argument("doc")
    c.add_argument("-o", "--output")
    c.add_argument("--no-verify", action="store_true",
                   help="skip the before/after rescan")
    c.add_argument("--force", action="store_true",
                   help="overwrite the output file if it already exists")
    c.add_argument("-q", "--quiet", action="store_true",
                   help="suppress progress output")
    c.add_argument("--json", action="store_true",
                   help="emit a machine-readable summary of the result")

    a = p.parse_args(argv)
    check_input(a.doc)

    if a.cmd == "scan":
        r = safe_scan(a.doc)
        if a.json:
            print(json.dumps({"path": r["path"], "parts": r["parts"],
                              "verdict": verdict(r)[0],
                              "findings": [f.as_dict() for f in r["findings"]]},
                             indent=2))
        else:
            print_report(r, a.verbose)
        trip = FAIL_LEVELS[a.fail_on]
        return EXIT_FINDINGS if any(f.severity in trip
                                    for f in r["findings"]) else EXIT_OK

    out = a.output
    if not out:
        base, ext = os.path.splitext(a.doc)
        out = "%s.clean%s" % (base, ext)
    check_output(out, a.doc, a.force)

    before = None if a.no_verify else safe_scan(a.doc)
    try:
        clean(a.doc, out, quiet=a.quiet or a.json)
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
            "input": a.doc, "output": out,
            "verdict_before": verdict(before)[0],
            "verdict_after": verdict(after)[0],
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
