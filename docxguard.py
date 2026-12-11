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
    "INCLUDE": (CRITICAL, "Pulls text from another file (old name of INCLUDETEXT)"),
    "DATABASE": (CRITICAL, "Queries an external database"),
    "RD": (CRITICAL, "Pulls another file into the table of contents"),
    "EMBED": (CRITICAL, "Embedded OLE object field"),
    "ADDIN": (HIGH, "Add-in data field"),
    "PRIVATE": (HIGH, "Private data stored by another application"),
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

# Fields that only format, number or cross-reference content inside the
# document. Any field not listed here or in FIELD_RISK is unknown, and is
# treated as risky: Word has field types that fetch or run things, and a
# blocklist would miss the ones nobody thought of.
SAFE_FIELDS = {
    "PAGE", "NUMPAGES", "SECTION", "SECTIONPAGES", "TOC", "TOA", "TC", "TA",
    "XE", "INDEX", "REF", "PAGEREF", "NOTEREF", "STYLEREF", "SEQ", "DATE",
    "TIME", "CREATEDATE", "SAVEDATE", "PRINTDATE", "EDITTIME", "TITLE",
    "SUBJECT", "KEYWORDS", "COMMENTS", "AUTHOR", "LASTSAVEDBY", "NUMWORDS",
    "NUMCHARS", "FILESIZE", "DOCPROPERTY", "DOCVARIABLE", "IF", "COMPARE",
    "=", "QUOTE", "SET", "SYMBOL", "EQ", "ADVANCE", "LISTNUM", "AUTONUM",
    "AUTONUMLGL", "AUTONUMOUT", "BIDIOUTLINE", "MERGEFIELD", "MERGEREC",
    "MERGESEQ", "NEXT", "NEXTIF", "SKIPIF", "FORMTEXT", "FORMCHECKBOX",
    "FORMDROPDOWN", "BARCODE", "DISPLAYBARCODE", "INFO", "TEMPLATE",
    "USERINITIALS", "USERADDRESS", "BIBLIOGRAPHY", "CITATION", "GREETINGLINE",
    "ADDRESSBLOCK", "ASK", "FILLIN",
}

# Internal relationships whose target is code or an import, whatever the
# part happens to be called.
INTERNAL_REL_RISK = {
    "vbaProject": (CRITICAL, "VBA macro project"),
    "oleObject": (CRITICAL, "Embedded OLE object"),
    "control": (CRITICAL, "ActiveX control"),
    "package": (CRITICAL, "Embedded package (another document inside this one)"),
    "aFChunk": (HIGH, "altChunk import of another document"),
    "attachedTemplate": (CRITICAL, "Attached template"),
}


# --------------------------------------------------------------------------
# canonical XML
#
# Every check in this file matches regular expressions against XML text,
# and XML can spell the same document many ways: any prefix for a namespace
# (or none, via a default namespace), single or double quotes, character
# references (&#68;DEAUTO), comments in odd places. Word reads them all the
# same. So every XML part is first parsed and re-serialized in one canonical
# spelling, and both scanning and cleaning work on that text only:
#
#   * namespaces the checks key on always carry the prefixes below;
#     package parts (.rels, [Content_Types].xml, app.xml) use a default
#     namespace, as the checks expect <Relationship>, <Override>, <Company>
#   * attributes are double-quoted; '<', '>', '&' and '"' are escaped, so a
#     regex can rely on [^>]* and [^<]* staying inside one tag or text node
#   * character references are decoded; comments, processing instructions
#     and DTDs are gone
#
# What cannot be parsed is not inspected, so it is a problem (and a CRITICAL
# finding), never skipped.
# --------------------------------------------------------------------------

import io  # noqa: E402
import html  # noqa: E402
import urllib.parse  # noqa: E402
import xml.etree.ElementTree as ET  # noqa: E402

CANONICAL_NS = {
    "w": ("http://schemas.openxmlformats.org/wordprocessingml/2006/main",
          "http://purl.oclc.org/ooxml/wordprocessingml/main"),
    "r": ("http://schemas.openxmlformats.org/officeDocument/2006/relationships",
          "http://purl.oclc.org/ooxml/officeDocument/relationships"),
    "mc": ("http://schemas.openxmlformats.org/markup-compatibility/2006",),
    "cp": ("http://schemas.openxmlformats.org/package/2006/metadata/core-properties",),
    "dc": ("http://purl.org/dc/elements/1.1/",),
    "dcterms": ("http://purl.org/dc/terms/",),
}
_URI_TO_CANON = {u: p for p, uris in CANONICAL_NS.items() for u in uris}

# Package parts whose root namespace becomes the default namespace.
DEFAULT_NS_ROOTS = {
    "http://schemas.openxmlformats.org/package/2006/relationships",
    "http://schemas.openxmlformats.org/package/2006/content-types",
    "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
    "http://purl.oclc.org/ooxml/officeDocument/extendedProperties",
}
_DEFAULT_TOKEN = "zzdefaultns"
_XML_NS = "http://www.w3.org/XML/1998/namespace"
_MC = CANONICAL_NS["mc"][0]
# Attributes whose values name namespace prefixes, so they follow a rename.
_MC_PREFIX_ATTRS = {"{%s}%s" % (_MC, a) for a in (
    "Ignorable", "ProcessContent", "PreserveElements", "PreserveAttributes",
    "MustUnderstand")} | {"Requires"}


class CanonError(Exception):
    pass


# Byte patterns an XML parser recognizes as the start of a document in some
# encoding, with or without a byte-order mark (XML 1.0, appendix F.1).
_XML_STARTS = (
    b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff",
    b"\xff\xfe\x00\x00", b"\x00\x00\x00<", b"<\x00\x00\x00", b"\x00<\x00?",
    b"<\x00?\x00", b"\x00<", b"<\x00",
)


def looks_like_xml(name, data, content_type=None):
    """Whether a part must be treated as XML. Word reads a part by its
    content type, not its name, so the content type decides first."""
    if content_type and (content_type.endswith("xml") or "+xml" in content_type):
        return True
    if XML_PART.search(name) or name.lower().endswith(".vml"):
        return True
    if data.startswith(_XML_STARTS):
        return True
    return data[:256].lstrip(b" \t\r\n").startswith(b"<")


# URL-like values in attributes: VML images (v:imagedata src, o:href) and
# similar fetch these directly, with no relationship involved.
_ATTR_URL = re.compile(
    r'(\s)((?!xmlns\b)[\w.\-]+(?::[\w.\-]+)?)="('
    r'(?:(?:https?|ftps?|file|smb|nfs|webdav)://|file:|mhtml:|\\\\|//)[^"]*)"',
    re.I)
_BENIGN_URL = re.compile(
    r"schemas\.openxmlformats\.org|schemas\.microsoft\.com|w3\.org|purl\.org|"
    r"openoffice\.org|purl\.oclc\.org/ooxml")


def attribute_urls(xml):
    """[(attribute name, value)] for every attribute that points outside."""
    out = []
    for m in _ATTR_URL.finditer(xml):
        val = html.unescape(m.group(3))
        if not _BENIGN_URL.search(val):
            out.append((m.group(2), val))
    return out


def blank_attribute_urls(xml):
    count = 0

    def fix(m):
        nonlocal count
        if _BENIGN_URL.search(html.unescape(m.group(3))):
            return m.group(0)
        count += 1
        return '%s%s=""' % (m.group(1), m.group(2))

    return _ATTR_URL.sub(fix, xml), count


def canonical_xml(data):
    """Parse an XML part and return it re-serialized canonically (str)."""
    decls, root_decls, root = [], [], None
    # A DTD can define entities that rewrite the text. The canonical output
    # shows the expanded result either way, but OOXML never has a DTD, so
    # its presence alone is reason enough to refuse.
    head = data[:65536]
    text = (head.decode("utf-16", "replace") if head[:2] in (b"\xff\xfe", b"\xfe\xff")
            else head.decode("utf-8", "replace"))
    doctype = "<!DOCTYPE" in text or "<!ENTITY" in text
    try:
        for ev, obj in ET.iterparse(io.BytesIO(data), events=("start-ns", "start")):
            if ev == "start-ns":
                decls.append(obj)
                if root is None:
                    root_decls.append(obj)
            elif root is None:
                root = obj
    except ET.ParseError as e:
        raise CanonError("not well-formed XML (%s)" % e)
    if root is None:
        raise CanonError("no root element")
    if doctype:
        raise CanonError("has a DTD (<!DOCTYPE>), which OOXML never uses")

    # Every namespace URI in use, and the prefix it will be written with.
    used = {u for _p, u in decls}
    for el in root.iter():
        for q in [el.tag] + list(el.attrib):
            if isinstance(q, str) and q.startswith("{"):
                used.add(q[1:].split("}", 1)[0])
    used.discard(_XML_NS)       # always 'xml', handled by ElementTree itself
    root_ns = root.tag[1:].split("}", 1)[0] if root.tag.startswith("{") else None
    default_ns = root_ns if root_ns in DEFAULT_NS_ROOTS else None

    plan = {}
    taken = set()
    for uri in sorted(used):
        canon = _URI_TO_CANON.get(uri)
        if canon:
            if canon in taken:
                raise CanonError("binds two different namespaces that both "
                                 "mean '%s' (strict and transitional)" % canon)
            plan[uri] = canon
            taken.add(canon)
    if default_ns:
        plan[default_ns] = _DEFAULT_TOKEN
        taken.add(_DEFAULT_TOKEN)
    doc_prefix = {}
    for p, u in decls:
        doc_prefix.setdefault(u, p)
    n = 0
    for uri in sorted(used):
        if uri in plan:
            continue
        p = doc_prefix.get(uri) or ""
        if (not re.match(r"^[A-Za-z_][\w.\-]*$", p) or p in taken
                or re.match(r"^ns\d+$", p) or p.lower().startswith("xml")):
            n += 1
            p = "x%d" % n
            while p in taken:
                n += 1
                p = "x%d" % n
        plan[uri] = p
        taken.add(p)

    # Prefix names that appear inside attribute values follow the rename.
    old_to_new = {}
    for p, u in root_decls + decls:
        if p and p not in old_to_new and u in plan:
            old_to_new[p] = plan[u]

    def rename_tokens(value):
        out = []
        for tok in value.split():
            pre, sep, rest = tok.partition(":")
            out.append(old_to_new.get(pre, pre) + sep + rest)
        return " ".join(out)

    for el in root.iter():
        for a in list(el.attrib):
            if a in _MC_PREFIX_ATTRS:
                el.set(a, rename_tokens(el.get(a)))
            if default_ns and a.startswith("{%s}" % default_ns):
                raise CanonError("an attribute is in the package namespace")

    for uri, p in plan.items():
        if p != _DEFAULT_TOKEN:
            ET.register_namespace(p, uri)
    if default_ns:
        ET.register_namespace(_DEFAULT_TOKEN, default_ns)
    for uri, p in plan.items():        # canonical prefixes win any clash
        if p in CANONICAL_NS:
            ET.register_namespace(p, uri)

    try:
        body = ET.tostring(root, encoding="unicode")
    except (ValueError, TypeError) as e:
        raise CanonError("could not be re-serialized (%s)" % e)
    if default_ns:
        body = (body.replace("<%s:" % _DEFAULT_TOKEN, "<")
                    .replace("</%s:" % _DEFAULT_TOKEN, "</")
                    .replace("xmlns:%s=" % _DEFAULT_TOKEN, "xmlns="))

    # ElementTree declares only the namespaces it uses. Word documents
    # declare many more on the root and list some in mc:Ignorable; an
    # undeclared prefix there makes Word call the file corrupt.
    end = body.find(">")
    head = body[:end]
    extra = []
    for _p, u in root_decls:
        p = plan.get(u)
        if p is None or p == _DEFAULT_TOKEN:
            continue
        if ' xmlns:%s="' % p not in head and ("xmlns:%s=" % p) not in "".join(extra):
            extra.append(' xmlns:%s="%s"' % (p, html.escape(u, quote=True)))
    if extra:
        cut = end - 1 if head.endswith("/") else end
        body = body[:cut] + "".join(extra) + body[cut:]
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
            + body)


def part_key(name):
    """OPC part names compare case-insensitively after percent-decoding."""
    return urllib.parse.unquote(name.lstrip("/")).lower()


class Package:
    """A zip package with every XML part in canonical form.

    ``problems`` lists everything that could not be inspected; callers must
    not report the package as clean, or copy parts through, if it is set.
    """

    def __init__(self, path):
        self.z = zipfile.ZipFile(path)
        self.infos = self.z.infolist()
        self.names = [i.filename for i in self.infos]
        self.problems = []
        self.xml = {}
        seen = {}
        for name in self.names:
            k = part_key(name)
            if k in seen:
                self.problems.append(
                    "%s duplicates %s; Word and this tool may read different "
                    "copies" % (name, seen[k]))
            else:
                seen[k] = name
        self.by_key = seen
        self.raw = {}
        for name in self.names:
            if name.endswith("/"):
                continue
            try:
                self.raw[name] = self.z.read(name)
            except Exception as e:      # unsupported compression, CRC, ...
                self.problems.append("%s could not be read (%s)" % (name, e))
        self._read_content_types()
        for name, data in self.raw.items():
            if name in self.xml:
                continue
            if not looks_like_xml(name, data, self.content_type(name)):
                continue
            try:
                self.xml[name] = canonical_xml(data)
            except CanonError as e:
                self.problems.append("%s: %s" % (name, e))

    def _read_content_types(self):
        self.overrides, self.defaults = {}, {}
        name = self.by_key.get(part_key("[Content_Types].xml"))
        if name is None or name not in self.raw:
            self.problems.append("no [Content_Types].xml")
            return
        try:
            xml = self.xml[name] = canonical_xml(self.raw[name])
        except CanonError as e:
            self.problems.append("%s: %s" % (name, e))
            return
        for m in re.finditer(r"<(Override|Default)\b[^>]*/?>", xml):
            tag = m.group(0)
            ct = re.search(r'\bContentType="([^"]*)"', tag)
            ct = html.unescape(ct.group(1)).strip().lower() if ct else ""
            if m.group(1) == "Override":
                pn = re.search(r'\bPartName="([^"]*)"', tag)
                if pn:
                    self.overrides[part_key(html.unescape(pn.group(1)))] = ct
            else:
                ext = re.search(r'\bExtension="([^"]*)"', tag)
                if ext:
                    self.defaults[html.unescape(ext.group(1)).lower()] = ct

    def content_type(self, name):
        ct = self.overrides.get(part_key(name))
        if ct is None:
            ct = self.defaults.get(os.path.splitext(name)[1].lstrip(".").lower())
        return ct

    def resolve(self, rels_name, target):
        """Zip entry name a relationship target points at, or the target
        itself (normalized) if no such entry exists."""
        target = urllib.parse.unquote(target.split("#", 1)[0])
        if target.startswith("/"):
            path = target.lstrip("/")
        else:
            base = os.path.dirname(os.path.dirname(rels_name))
            path = os.path.normpath(os.path.join(base, target)).replace("\\", "/")
        return self.by_key.get(part_key(path), path)

    def relationships(self):
        """Every relationship as (rels part, id, type, target, external)."""
        out = []
        for name, xml in self.xml.items():
            if not name.lower().endswith(".rels"):
                continue
            for m in re.finditer(r"<Relationship\b[^>]*/?>", xml):
                tag = m.group(0)
                rid = re.search(r'\bId="([^"]+)"', tag)
                typ = re.search(r'\bType="[^"]*/([^"/]+)"', tag)
                tgt = re.search(r'\bTarget="([^"]*)"', tag)
                # Anything but exactly "Internal" is external: LibreOffice
                # treats "external" (any case) that way, and so must we.
                tm = re.search(r'\bTargetMode="([^"]*)"', tag)
                ext = tm and html.unescape(tm.group(1)) != "Internal"
                out.append((name,
                            rid.group(1) if rid else "?",
                            typ.group(1) if typ else "?",
                            html.unescape(tgt.group(1)) if tgt else "",
                            bool(ext)))
        return out


# Complex fields: begin / instruction / separate / result / end, possibly
# nested, with the instruction split over any number of runs.
_FIELD_TOKEN = re.compile(
    r'<w:fldChar\b[^>]*\bw:fldCharType="(begin|separate|end)"[^>]*>'
    r'|<w:(?:del)?instrText\b[^>]*>([^<]*)</w:(?:del)?instrText>')


def complex_fields(xml):
    """Yield (instruction, [(start, end) spans of its instruction text])."""
    stack = []
    for m in _FIELD_TOKEN.finditer(xml):
        kind = m.group(1)
        if kind == "begin":
            stack.append({"text": [], "spans": [], "instr": True})
        elif kind == "separate":
            if stack:
                stack[-1]["instr"] = False
        elif kind == "end":
            if stack:
                f = stack.pop()
                yield html.unescape("".join(f["text"])), f["spans"]
        else:
            span = (m.start(2), m.end(2))
            target = next((f for f in reversed(stack) if f["instr"]), None)
            if target is None:      # instruction text outside any field
                yield html.unescape(m.group(2)), [span]
                continue
            target["text"].append(m.group(2))
            target["spans"].append(span)
    for f in stack:                 # unterminated fields
        yield html.unescape("".join(f["text"])), f["spans"]


_SIMPLE_FIELD = re.compile(r'(<w:fldSimple\b[^>]*?\bw:instr=")([^"]*)(")')


def field_keyword(instr):
    instr = instr.strip()
    return instr.split(None, 1)[0].upper() if instr else ""


def field_risk(instr):
    """(severity, detail) for a field instruction; None if harmless."""
    kw = field_keyword(instr)
    if not kw:
        return None
    if kw in FIELD_RISK:
        return FIELD_RISK[kw]
    if kw in SAFE_FIELDS:
        return None
    return (HIGH, "Unrecognized field code")


class Finding:
    def __init__(self, severity, kind, detail):
        self.severity = severity
        self.kind = kind
        self.detail = detail
        self.sample = []

    def as_dict(self):
        return {"severity": self.severity, "kind": self.kind,
                "detail": self.detail, "samples": self.sample}


def external_rels(pkg):
    """Every TargetMode="External" relationship, as (part, id, type, target)."""
    return [(part, rid, typ, tgt)
            for part, rid, typ, tgt, ext in pkg.relationships() if ext]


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

    pkg = Package(path)
    z = pkg.z
    names = pkg.names
    xml_parts = pkg.xml

    # -- anything that could not be inspected ------------------------------
    for p in pkg.problems:
        add(CRITICAL, "parse-error",
            "Part of the package could not be parsed, so it was not inspected",
            p[:200])

    # -- zip hygiene -------------------------------------------------------
    for n in names:
        if n.startswith("/") or ".." in n.replace("\\", "/").split("/"):
            add(CRITICAL, "zip-path-traversal",
                "Entry name escapes the archive root", n)
    for pattern, sev, detail in BINARY_RISK:
        for n in names:
            if pattern.search(n):
                add(sev, "part:" + detail.split()[0].lower(), detail,
                    "%s (%d bytes)" % (n, z.getinfo(n).file_size))

    # -- relationships -------------------------------------------------------
    for part, rid, typ, target, ext in pkg.relationships():
        if ext:
            sev, detail = REL_RISK.get(typ, (HIGH, "External relationship (%s)" % typ))
            kind = "rel:" + typ
            if target.lower().startswith("mailto:"):
                sev, detail, kind = MEDIUM, "External mailto: link", "rel:mailto"
            add(sev, kind, detail, target[:150])
        elif typ in INTERNAL_REL_RISK:
            # Code or imports, found by relationship type whatever the part
            # is called.
            sev, detail = INTERNAL_REL_RISK[typ]
            add(sev, "rel:" + typ, detail, pkg.resolve(part, target))

    # -- field codes, complex (possibly split over runs) and simple ----------
    for n, xml in xml_parts.items():
        instrs = [i for i, _spans in complex_fields(xml)]
        instrs += [html.unescape(m.group(2)) for m in _SIMPLE_FIELD.finditer(xml)]
        for instr in instrs:
            risk = field_risk(instr)
            if risk:
                kw = field_keyword(instr)
                kind = "field:" + kw if kw in FIELD_RISK else "field:unknown"
                add(risk[0], kind, risk[1], instr.strip()[:150])
        if re.search(r"<w:altChunk\b", xml):
            add(HIGH, "altChunk", "Embedded external content chunk", n)

    # -- attributes that fetch from outside without a relationship --------
    for n, xml in xml_parts.items():
        if n.lower().endswith(".rels"):
            continue
        for attr, val in attribute_urls(xml):
            unc = val.startswith(("\\\\", "//")) or val.lower().startswith(
                ("file:", "smb:", "nfs:"))
            add(CRITICAL if unc else HIGH, "attr-url",
                "External reference in an attribute (fetched without a "
                "relationship)", "%s: %s=%s" % (n, attr, val[:120]))

    # -- settings (searched in every part: the settings part can be renamed)
    for n, xml in xml_parts.items():
        for key, (sev, detail) in SETTINGS_RISK.items():
            if re.search(r"<w:%s\b" % key, xml):
                add(sev, "setting:" + key, detail, n)

    # -- review residue, which leaks internal deliberation ------------------
    for n, xml in xml_parts.items():
        if re.search(r"<w:(ins|del|moveFrom|moveTo)\b", xml):
            add(HIGH, "tracked-changes",
                "Tracked insertions/deletions are still in the file", n)
        if re.search(r"<w:(commentRangeStart|commentReference|comments)\b", xml):
            add(HIGH, "comments", "Reviewer comments are still in the file", n)

    # -- any URL in any XML part -------------------------------------------
    urls = set()
    for n, xml in xml_parts.items():
        for u in re.findall(r"https?://[^\s\"'<>)]+", html.unescape(xml)):
            if "schemas.openxmlformats.org" in u or "schemas.microsoft.com" in u:
                continue
            if "w3.org" in u or "purl.org" in u or "openoffice.org" in u:
                continue
            if "purl.oclc.org/ooxml" in u:
                continue
            urls.add(u)
    for u in sorted(urls):
        add(MEDIUM, "url-in-xml", "URL present in a document part", u[:150])

    # -- metadata ----------------------------------------------------------
    for n, xml in xml_parts.items():
        if not re.search(r"<(cp:coreProperties|Properties)\b", xml):
            continue
        for m in re.finditer(r"<(?:dcterms|dc|cp):([A-Za-z]+)[^>]*>([^<]+)<", xml):
            if m.group(1) == "coreProperties" or not m.group(2).strip():
                continue
            add(INFO, "metadata", "Document property", "%s = %s"
                % (m.group(1), html.unescape(m.group(2)).strip()[:100]))
        for tag in ("Company", "Manager", "Template", "LastModifiedBy"):
            mm = re.search(r"<%s>([^<]*)</%s>" % (tag, tag), xml)
            if mm and mm.group(1).strip():
                add(INFO, "metadata", "Document property",
                    "%s = %s" % (tag, html.unescape(mm.group(1))[:100]))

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


def posix_rels_source(rels_name):
    """The part a .rels part describes: word/_rels/document.xml.rels ->
    word/document.xml; _rels/.rels -> the package itself ('')."""
    d, f = os.path.split(rels_name)
    parent = os.path.dirname(d)
    src = f[:-5] if f.lower().endswith(".rels") else f
    return (parent + "/" + src) if parent else src


def neutralize_fields(xml):
    """Blank out the instruction of every field that reaches outside or is
    not known to be harmless. Returns (xml, number of fields neutralized).

    The field's cached result -- the text the reader actually sees -- lives in
    separate runs and is left untouched.
    """
    def dangerous(instr):
        risk = field_risk(instr)
        return bool(risk) and risk[0] in (CRITICAL, HIGH)

    spans = []
    count = 0
    for instr, field_spans in complex_fields(xml):
        if field_spans and dangerous(instr):
            spans.extend(field_spans)
            count += 1
    for s, e in sorted(spans, reverse=True):
        xml = xml[:s] + xml[e:]

    def fix_simple(m):
        nonlocal count
        if dangerous(html.unescape(m.group(2))):
            count += 1
            return m.group(1) + m.group(3)
        return m.group(0)

    return _SIMPLE_FIELD.sub(fix_simple, xml), count


def clean(path, out, quiet=False):
    pkg = Package(path)
    if pkg.problems:
        raise SystemExit(
            "refusing to clean: part of the package could not be parsed (%s)"
            % "; ".join(pkg.problems[:3]))
    zin = pkg.z
    names = pkg.names
    rels = pkg.relationships()

    ext = [r for r in rels if r[4]]
    external_ids = {rid for _part, rid, _t, _tg, _e in ext}

    unsafe = [n for n in names
              if n.startswith("/") or ".." in n.replace("\\", "/").split("/")]
    dropped_set = set(n for n in names if DROP_PART.search(n)) | set(unsafe)

    # A relationship of a dangerous type takes its target part with it.
    for part, rid, typ, target, is_ext in rels:
        if not is_ext and typ in DROP_REL_TYPES and target:
            dropped_set.add(pkg.resolve(part, target))
    # Relationship ids are local to their .rels part, so track them per part.
    dead = set()
    for part, rid, typ, target, is_ext in rels:
        if is_ext:
            continue
        if typ in DROP_REL_TYPES or (target and pkg.resolve(part, target) in dropped_set):
            dead.add((part, rid))
    # A part whose own relationships are about to vanish takes its .rels too.
    for n in names:
        if n.lower().endswith(".rels"):
            src = posix_rels_source(n)
            if src in dropped_set:
                dropped_set.add(n)

    dropped_parts = [n for n in names if n in dropped_set]
    stats = {"external_rels": len(ext), "dropped_parts": len(dropped_parts),
             "hyperlinks_unwrapped": 0, "fields_neutralized": 0,
             "revisions_accepted": 0, "comments_removed": 0,
             "altchunks_removed": 0, "unsafe_names": len(unsafe)}
    dropped_keys = {part_key(n) for n in dropped_parts}

    zout = zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED)
    for info in pkg.infos:
        name = info.filename
        if name in dropped_set:
            continue
        if name not in pkg.xml:
            zout.writestr(info, pkg.raw[name])
            continue
        xml = pkg.xml[name]

        if re.search(r"<cp:coreProperties\b", xml):
            zout.writestr(name, EMPTY_CORE)
            continue
        if re.search(r"<Properties\b", xml):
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

        if name.lower().endswith(".rels"):
            def drop_rel(m, name=name):
                tag = m.group(0)
                rid = re.search(r'\bId="([^"]+)"', tag)
                tm = re.search(r'\bTargetMode="([^"]*)"', tag)
                if tm and html.unescape(tm.group(1)) != "Internal":
                    return ""
                if rid and (name, rid.group(1)) in dead:
                    return ""
                return tag
            zout.writestr(name, re.sub(r"<Relationship\b[^>]*/?>", drop_rel, xml))
            continue

        if re.search(r"<Types\b", xml):
            def drop_override(m):
                pn = re.search(r'\bPartName="([^"]*)"', m.group(0))
                if pn and part_key(html.unescape(pn.group(1))) in dropped_keys:
                    return ""
                return m.group(0)
            xml = re.sub(r"<Override\b[^>]*/>", drop_override, xml)
            # Drop Default declarations for extensions no longer in the
            # package, so a scanner cannot match on a stale "vbaProject".
            surviving_exts = {os.path.splitext(n)[1].lstrip(".").lower()
                              for n in names if n not in dropped_set}

            def drop_default(m):
                e = re.search(r'\bExtension="([^"]*)"', m.group(0))
                if e and e.group(1).lower() not in surviving_exts:
                    return ""
                return m.group(0)

            xml = re.sub(r"<Default\b[^>]*/>", drop_default, xml)
            zout.writestr(name, xml)
            continue

        xml, nu = blank_attribute_urls(xml)
        stats["attribute_urls_removed"] = stats.get("attribute_urls_removed", 0) + nu
        if "<w:" in xml:
            for key in ("attachedTemplate", "linkStyles", "mailMerge"):
                xml = transform_element(xml, key, "drop")
            before_links = xml.count("<w:hyperlink")
            xml = unwrap_hyperlinks(xml, external_ids)
            stats["hyperlinks_unwrapped"] += before_links - xml.count("<w:hyperlink")
            xml, nf = neutralize_fields(xml)
            stats["fields_neutralized"] += nf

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
