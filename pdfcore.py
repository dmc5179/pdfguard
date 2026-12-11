"""Minimal PDF object parser / rewriter built on the standard library only.

Scope: enough of the PDF syntax to enumerate every indirect object (including the
ones hidden inside /ObjStm compressed object streams), walk dictionaries, delete
keys at any nesting depth, garbage-collect unreachable objects, and emit a
structurally fresh file with a classic cross-reference table.

Object bodies are carried around as opaque byte slices wherever possible, so a
rewrite never re-encodes a content stream, an image or a font program.
"""

import re
import zlib

WS = b"\x00\t\n\x0c\r "
DELIM = b"()<>[]{}/%"


class PdfError(Exception):
    pass


def _is_ws(c):
    return c in WS


def _is_delim(c):
    return c in DELIM


def skip_ws(buf, i):
    """Advance past whitespace and comments."""
    n = len(buf)
    while i < n:
        c = buf[i]
        if c in WS:
            i += 1
        elif c == 0x25:  # '%'
            while i < n and buf[i] not in b"\r\n":
                i += 1
        else:
            break
    return i


def name_end(buf, i):
    """End offset of the /Name token starting at i."""
    n = len(buf)
    j = i + 1
    while j < n and not _is_ws(buf[j]) and not _is_delim(buf[j]):
        j += 1
    return j


def string_end(buf, i):
    """End offset of the ( ... ) literal string starting at i."""
    n = len(buf)
    depth = 0
    j = i
    while j < n:
        c = buf[j]
        if c == 0x5C:  # backslash
            j += 2
            continue
        if c == 0x28:  # (
            depth += 1
        elif c == 0x29:  # )
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    raise PdfError("unterminated literal string")


def hexstring_end(buf, i):
    j = buf.find(b">", i)
    if j < 0:
        raise PdfError("unterminated hex string")
    return j + 1


_REF_RE = re.compile(rb"\d+[\x00\t\n\x0c\r ]+\d+[\x00\t\n\x0c\r ]+R(?![a-zA-Z0-9])")

# Bytes that may appear unescaped in a canonical name: printable ASCII minus
# delimiters and the '#' escape character itself.
_NAME_REGULAR = frozenset(c for c in range(0x21, 0x7F) if c not in DELIM and c != 0x23)
_HEX = frozenset(b"0123456789abcdefABCDEF")


def canonical_name(raw):
    """Canonical spelling of a name body (without the leading '/').

    PDF lets any byte of a name be written as #xx, so /J#61vaScript is the
    same name as /JavaScript. Viewers decode the escapes; a scanner that
    compares raw bytes does not, which makes escaping a trivial way to slip a
    risky key past it. Decode every escape, then re-escape only the bytes that
    cannot appear literally.
    """
    out = bytearray()
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c == 0x23 and i + 2 < n and raw[i + 1] in _HEX and raw[i + 2] in _HEX:
            c = int(raw[i + 1 : i + 3], 16)
            i += 3
        else:
            i += 1
        if c in _NAME_REGULAR:
            out.append(c)
        else:
            out += b"#%02X" % c
    return bytes(out)


def canonical_names(buf):
    """Rewrite every name token in buf to its canonical spelling.

    Literal strings, hex strings and comments are copied unchanged. Only use
    this on dictionary / value syntax, never on stream data.
    """
    if b"#" not in buf:
        return buf
    out = bytearray()
    i, n, last = 0, len(buf), 0
    while i < n:
        c = buf[i]
        if c == 0x28:  # '('
            try:
                i = string_end(buf, i)
            except PdfError:
                break
        elif c == 0x3C:  # '<'
            if buf[i + 1 : i + 2] == b"<":
                i += 2
                continue
            try:
                i = hexstring_end(buf, i)
            except PdfError:
                break
        elif c == 0x25:  # '%' comment
            while i < n and buf[i] not in b"\r\n":
                i += 1
        elif c == 0x2F:  # '/'
            j = name_end(buf, i)
            raw = buf[i + 1 : j]
            if b"#" in raw:
                out += buf[last:i] + b"/" + canonical_name(raw)
                last = j
            i = j
        else:
            i += 1
    out += buf[last:]
    return bytes(out)


def value_end(buf, i):
    """End offset of the object value that starts at i."""
    i = skip_ws(buf, i)
    n = len(buf)
    if i >= n:
        raise PdfError("value past end of buffer")
    c = buf[i]
    if c == 0x3C:  # '<'
        if buf[i + 1 : i + 2] == b"<":
            return dict_end(buf, i)
        return hexstring_end(buf, i)
    if c == 0x28:  # '('
        return string_end(buf, i)
    if c == 0x5B:  # '['
        return array_end(buf, i)
    if c == 0x2F:  # '/'
        return name_end(buf, i)
    m = _REF_RE.match(buf, i)
    if m:
        return m.end()
    j = i
    while j < n and not _is_ws(buf[j]) and not _is_delim(buf[j]):
        j += 1
    return j if j > i else i + 1


def dict_end(buf, i):
    """End offset (just past '>>') of the dictionary starting at i."""
    _, end = dict_items(buf, i)
    return end


def array_end(buf, i):
    """End offset (just past ']') of the array starting at i."""
    _, end = array_items(buf, i)
    return end


def dict_items(buf, start):
    """Parse a '<<' dictionary. Returns ([(key_s, key_e, val_s, val_e)], end)."""
    if buf[start : start + 2] != b"<<":
        raise PdfError("not a dictionary")
    i = start + 2
    items = []
    n = len(buf)
    while True:
        i = skip_ws(buf, i)
        if i >= n:
            raise PdfError("unterminated dictionary")
        if buf[i : i + 2] == b">>":
            return items, i + 2
        if buf[i] != 0x2F:
            raise PdfError("dictionary key is not a name at offset %d" % i)
        ks, ke = i, name_end(buf, i)
        vs = skip_ws(buf, ke)
        ve = value_end(buf, vs)
        items.append((ks, ke, vs, ve))
        i = ve


def array_items(buf, start):
    """Parse a '[' array. Returns ([(val_s, val_e)], end)."""
    if buf[start : start + 1] != b"[":
        raise PdfError("not an array")
    i = start + 1
    items = []
    n = len(buf)
    while True:
        i = skip_ws(buf, i)
        if i >= n:
            raise PdfError("unterminated array")
        if buf[i] == 0x5D:  # ']'
            return items, i + 1
        vs = i
        ve = value_end(buf, vs)
        items.append((vs, ve))
        i = ve


# --------------------------------------------------------------------------
# stream decoding
# --------------------------------------------------------------------------


def apply_png_predictor(data, colors, bpc, columns):
    """Undo the PNG row predictors used by /DecodeParms /Predictor >= 10."""
    bpp = max(1, (colors * bpc + 7) // 8)
    rowlen = (columns * colors * bpc + 7) // 8
    out = bytearray()
    prev = bytearray(rowlen)
    i = 0
    n = len(data)
    while i + 1 <= n - 1:
        ft = data[i]
        row = bytearray(data[i + 1 : i + 1 + rowlen])
        if len(row) < rowlen:
            row.extend(b"\x00" * (rowlen - len(row)))
        i += 1 + rowlen
        if ft == 1:
            for k in range(bpp, rowlen):
                row[k] = (row[k] + row[k - bpp]) & 0xFF
        elif ft == 2:
            for k in range(rowlen):
                row[k] = (row[k] + prev[k]) & 0xFF
        elif ft == 3:
            for k in range(rowlen):
                left = row[k - bpp] if k >= bpp else 0
                row[k] = (row[k] + ((left + prev[k]) >> 1)) & 0xFF
        elif ft == 4:
            for k in range(rowlen):
                a = row[k - bpp] if k >= bpp else 0
                b = prev[k]
                c = prev[k - bpp] if k >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[k] = (row[k] + pr) & 0xFF
        out.extend(row)
        prev = row
    return bytes(out)


def _int_key(dict_bytes, key, default=None):
    m = re.search(
        rb"/" + key + rb"[\x00\t\n\x0c\r ]*(\d+)(?![0-9])", dict_bytes
    )
    return int(m.group(1)) if m else default


# Filter names, full and abbreviated, to the short form used below.
_FILTER_ALIAS = {
    b"FlateDecode": b"Flate", b"Fl": b"Flate",
    b"ASCIIHexDecode": b"ASCIIHex", b"AHx": b"ASCIIHex",
    b"ASCII85Decode": b"ASCII85", b"A85": b"ASCII85",
    b"LZWDecode": b"LZW",
}


def decode_stream(dict_bytes, raw):
    """Best-effort decode of a stream. Returns bytes, or None if not decodable.

    Only the filters that matter for finding hidden structure are handled;
    image codecs are deliberately left alone.
    """
    if b"/Filter" not in dict_bytes:
        return raw
    fm = re.search(rb"/Filter[\x00\t\n\x0c\r ]*(\[[^\]]*\]|/[A-Za-z0-9]+)", dict_bytes)
    if not fm:
        return None
    filters = [_FILTER_ALIAS.get(f, f)
               for f in re.findall(rb"/([A-Za-z0-9]+)", fm.group(1))]
    data = raw
    for f in filters:
        if f == b"Flate":
            try:
                data = zlib.decompress(data)
            except zlib.error:
                try:
                    data = zlib.decompressobj().decompress(data)
                except zlib.error:
                    return None
        elif f == b"ASCIIHex":
            hexpart = re.sub(rb"[^0-9A-Fa-f]", b"", data.split(b">")[0])
            if len(hexpart) % 2:
                hexpart += b"0"
            data = bytes.fromhex(hexpart.decode("ascii"))
        elif f == b"ASCII85":
            try:
                import base64

                payload = data.strip()
                if payload.startswith(b"<~"):
                    payload = payload[2:]
                data = base64.a85decode(payload, adobe=True)
            except Exception:
                return None
        elif f == b"LZW":
            return None  # rare, and not worth a decoder here
        else:
            return None  # image / unknown codec: leave it alone

    pred = _int_key(dict_bytes, b"Predictor", 1)
    if pred and pred >= 10:
        colors = _int_key(dict_bytes, b"Colors", 1)
        bpc = _int_key(dict_bytes, b"BitsPerComponent", 8)
        columns = _int_key(dict_bytes, b"Columns", 1)
        try:
            data = apply_png_predictor(data, colors, bpc, columns)
        except Exception:
            return None
    return data


# --------------------------------------------------------------------------
# document model
# --------------------------------------------------------------------------


class Obj:
    """One indirect object.

    ``body`` is the raw bytes between 'obj' and 'endobj' for a top-level
    object (dictionary plus 'stream ... endstream' if present), or the raw
    bytes of the value for an object unpacked from an /ObjStm.
    """

    __slots__ = ("num", "gen", "body", "dict_s", "dict_e", "stream", "from_objstm",
                 "problem")

    def __init__(self, num, gen, body, from_objstm=False):
        self.num = num
        self.gen = gen
        self.body = body
        self.from_objstm = from_objstm
        self.problem = None     # why the object could not be fully parsed
        self._locate()
        self._canonicalize()

    def _locate(self):
        self.dict_s = self.dict_e = self.stream = None
        b = self.body
        i = skip_ws(b, 0)
        if b[i : i + 2] == b"<<":
            try:
                self.dict_s = i
                self.dict_e = dict_end(b, i)
            except PdfError as e:
                self.dict_s = self.dict_e = None
                self.problem = "dictionary could not be parsed (%s)" % e
                return
            j = skip_ws(b, self.dict_e)
            if b[j : j + 6] == b"stream":
                j += 6
                if b[j : j + 2] == b"\r\n":
                    j += 2
                elif b[j : j + 1] in (b"\n", b"\r"):
                    j += 1
                end = b.rfind(b"endstream")
                if end >= j:
                    self.stream = (j, end)
                else:
                    self.problem = "stream has no endstream"
        else:
            try:
                value_end(b, i)
            except PdfError as e:
                self.problem = "value could not be parsed (%s)" % e

    def _canonicalize(self):
        """Spell every name in the object's syntax canonically (see
        canonical_name), so that every later check sees /JavaScript however
        the file wrote it. Stream data is never touched."""
        b = self.body
        if self.dict_s is not None:
            head = canonical_names(b[: self.dict_e])
            if head != b[: self.dict_e]:
                self.body = head + b[self.dict_e :]
                self._locate()
        elif self.stream is None:
            cut = b.find(b"stream") if self.problem else -1
            if cut < 0:
                self.body = canonical_names(b)
            else:
                self.body = canonical_names(b[:cut]) + b[cut:]

    @property
    def dict_bytes(self):
        if self.dict_s is None:
            return b""
        return self.body[self.dict_s : self.dict_e]

    @property
    def value_bytes(self):
        """The object's syntax with any stream data left out: the dictionary
        for a dictionary object, the whole value for an array, string, etc.,
        and for an object that would not parse, everything before a 'stream'
        keyword -- so a scanner never skips an object just because it is not
        a well-formed dictionary."""
        if self.dict_s is not None:
            return self.dict_bytes
        b = self.body
        cut = b.find(b"stream")
        return b if cut < 0 else b[:cut]

    @property
    def stream_bytes(self):
        if not self.stream:
            return None
        return self.body[self.stream[0] : self.stream[1]]

    def decoded_stream(self):
        raw = self.stream_bytes
        if raw is None:
            return None
        return decode_stream(self.dict_bytes, raw)

    def type_name(self):
        m = re.search(rb"/Type[\x00\t\n\x0c\r ]*/([A-Za-z0-9]+)", self.dict_bytes)
        return m.group(1).decode("latin-1") if m else None


_OBJ_RE = re.compile(rb"(?<![0-9])(\d+)[\x00\t\n\x0c\r ]+(\d+)[\x00\t\n\x0c\r ]+obj\b")
_XREF_KW = re.compile(rb"(?<![A-Za-z])xref[\x00\t\n\x0c\r ]+")
_XREF_SUB = re.compile(rb"(\d+)[ \t]+(\d+)[\x00\t\n\x0c\r ]+")
_XREF_ENTRY = re.compile(rb"(\d{10})[ ](\d{5})[ ]([nf])")
_XREF_PTR = re.compile(
    rb"(?:startxref|/Prev|/XRefStm)[\x00\t\n\x0c\r ]*(\d+)"
    rb"(?![\x00\t\n\x0c\r ]+\d+[\x00\t\n\x0c\r ]+R)(?![0-9])")


class Document:
    def __init__(self, data):
        self.data = data
        self.objects = {}        # num -> Obj   (last definition wins)
        self.objstm_nums = set()
        self.trailer_root = None
        self.trailer_info = None
        self.encrypted = False
        # Everything this parser could not make sense of. Each entry is a
        # place where a viewer may find content that no check here has seen,
        # so callers must not treat the document as inspected if any exist.
        self.problems = []
        self.shadowed = []       # superseded definitions, still scanned
        self.header = data[:9] if data[:5] == b"%PDF-" else b"%PDF-1.7"
        self._parse_top_level()
        self._read_trailers()
        self._expand_objstms()
        self._check_xref()
        self._check_structure()

    # -- parsing ----------------------------------------------------------

    def _parse_top_level(self):
        data = self.data
        stream_span = (0, 0)    # data range of the last stream parsed
        self._stream_spans = []  # data ranges of every top-level stream
        self._skipped = {}       # offset -> num of unparsable matches in streams
        for m in _OBJ_RE.finditer(data):
            num, gen = int(m.group(1)), int(m.group(2))
            start = m.end()
            # "N G obj" inside another object's stream data is usually a
            # coincidence of binary bytes. Still parse it (a viewer following
            # a crafted xref offset could land there). A failure there is
            # remembered, not reported: _check_xref reports it if the xref
            # points at it, or if the xref is unusable and a viewer would
            # rebuild it by scanning the raw bytes.
            inside_stream = stream_span[0] <= m.start() < stream_span[1]
            end = self._object_end(start)
            if end is None:
                if inside_stream:
                    self._skipped[m.start()] = num
                else:
                    self.problems.append(
                        "object %d at offset %d has no end (truncated file?)"
                        % (num, m.start()))
                continue
            obj = Obj(num, gen, data[start:end])
            if obj.problem and inside_stream:
                self._skipped[m.start()] = num
                continue
            if obj.stream and not inside_stream:
                stream_span = (start + obj.stream[0], start + obj.stream[1])
                self._stream_spans.append(stream_span)
            # Later definitions (incremental updates) override earlier ones;
            # the earlier ones are kept for scanning.
            if num in self.objects:
                self.shadowed.append(self.objects[num])
            self.objects[num] = obj

    def _object_end(self, start):
        """Find the end of an object body beginning just after 'obj'."""
        data = self.data
        i = skip_ws(data, start)
        if data[i : i + 2] == b"<<":
            try:
                de = dict_end(data, i)
            except PdfError:
                e = data.find(b"endobj", start)
                return e if e > 0 else None
            j = skip_ws(data, de)
            if data[j : j + 6] == b"stream":
                es = data.find(b"endstream", j)
                if es < 0:
                    return None
                e = data.find(b"endobj", es)
                return e if e > 0 else es + 9
            e = data.find(b"endobj", de)
            return e if e > 0 else de
        e = data.find(b"endobj", start)
        return e if e > 0 else None

    def _read_trailers(self):
        data = self.data
        for m in re.finditer(rb"trailer", data):
            i = skip_ws(data, m.end())
            if data[i : i + 2] != b"<<":
                continue
            try:
                d = data[i : dict_end(data, i)]
            except PdfError as e:
                self.problems.append(
                    "trailer at offset %d could not be parsed (%s)" % (m.start(), e))
                continue
            self._absorb_trailer(canonical_names(d))
        # Cross-reference streams carry the same keys in their dictionary.
        for obj in self.objects.values():
            if obj.type_name() == "XRef":
                self._absorb_trailer(obj.dict_bytes)
        if self.trailer_root is None:
            for num, obj in self.objects.items():
                if obj.type_name() == "Catalog":
                    self.trailer_root = num
                    break

    def _absorb_trailer(self, d):
        m = re.search(rb"/Root[\x00\t\n\x0c\r ]*(\d+)[\x00\t\n\x0c\r ]+\d+[\x00\t\n\x0c\r ]+R", d)
        if m:
            self.trailer_root = int(m.group(1))
        m = re.search(rb"/Info[\x00\t\n\x0c\r ]*(\d+)[\x00\t\n\x0c\r ]+\d+[\x00\t\n\x0c\r ]+R", d)
        if m:
            self.trailer_info = int(m.group(1))
        if b"/Encrypt" in d:
            self.encrypted = True

    def _expand_objstms(self):
        """Unpack every /ObjStm so its contents become first-class objects."""
        for num, obj in list(self.objects.items()):
            if obj.type_name() != "ObjStm":
                continue
            self.objstm_nums.add(num)
            data = obj.decoded_stream()
            if data is None:
                self.problems.append(
                    "object stream %d could not be decoded, so the objects "
                    "inside it were not inspected" % num)
                continue
            n = _int_key(obj.dict_bytes, b"N", 0)
            first = _int_key(obj.dict_bytes, b"First", 0)
            header = data[:first]
            nums = [int(x) for x in re.findall(rb"\d+", header)]
            pairs = list(zip(nums[0::2], nums[1::2]))[:n]
            if len(pairs) < n or first > len(data):
                self.problems.append(
                    "object stream %d declares %d objects but its index lists %d"
                    % (num, n, len(pairs)))
            for idx, (onum, off) in enumerate(pairs):
                s = first + off
                e = first + pairs[idx + 1][1] if idx + 1 < len(pairs) else len(data)
                if s > len(data) or e < s:
                    self.problems.append(
                        "object %d in object stream %d has an impossible offset"
                        % (onum, num))
                    continue
                o = Obj(onum, 0, data[s:e].strip(), from_objstm=True)
                if onum in self.objects and not self.objects[onum].from_objstm:
                    # A top-level definition of the same number is the one
                    # kept, but which one a viewer uses depends on the xref,
                    # so the other is still scanned.
                    self.shadowed.append(o)
                    continue
                if onum in self.objects:
                    self.shadowed.append(self.objects[onum])
                self.objects[onum] = o

    def _check_structure(self):
        for obj in list(self.objects.values()) + self.shadowed:
            if obj.problem:
                self.problems.append("object %d: %s" % (obj.num, obj.problem))
        if b"%%EOF" not in self.data:
            self.problems.append("no %%EOF marker: the file is truncated")
        if not self.objects:
            self.problems.append("no PDF objects found")
        elif self.trailer_root is None or self.trailer_root not in self.objects:
            self.problems.append("no document catalog found")

    # -- cross-reference check ---------------------------------------------
    #
    # Objects are found here by scanning the raw bytes for "N G obj", but a
    # viewer fetches them by the byte offsets in the cross-reference table.
    # The two agree on any honest file. They disagree when the xref aims at
    # bytes this parser did not treat as an object -- for example a copy of
    # the catalog tucked inside an image's stream data -- and that is exactly
    # where content can hide from every check here.

    def _xref_entries(self):
        """[(num, offset)] for every in-use, uncompressed xref entry, from
        classic tables and cross-reference streams. None if the file has no
        cross-reference data at all."""
        data = self.data
        entries = []
        found = False
        for m in _XREF_KW.finditer(data):
            i = m.end()
            while True:
                i = skip_ws(data, i)     # viewers also skip comments here
                hm = _XREF_SUB.match(data, i)
                if not hm:
                    break
                found = True
                first, count = int(hm.group(1)), int(hm.group(2))
                i = hm.end()
                for k in range(count):
                    em = _XREF_ENTRY.match(data, i)
                    if not em:
                        break
                    if em.group(3) == b"n":
                        entries.append((first + k, int(em.group(1))))
                    i = skip_ws(data, em.end())
        for obj in self.all_versions():
            if obj.type_name() != "XRef" or obj.from_objstm:
                continue
            found = True
            rows = obj.decoded_stream()
            d = obj.dict_bytes
            wm = re.search(rb"/W[\x00\t\n\x0c\r ]*\[([^\]]*)\]", d)
            if rows is None or not wm:
                self.problems.append(
                    "cross-reference stream %d could not be decoded" % obj.num)
                continue
            w = [int(x) for x in re.findall(rb"\d+", wm.group(1))]
            if len(w) != 3 or sum(w) == 0:
                self.problems.append(
                    "cross-reference stream %d has a malformed /W" % obj.num)
                continue
            im = re.search(rb"/Index[\x00\t\n\x0c\r ]*\[([^\]]*)\]", d)
            if im:
                idx = [int(x) for x in re.findall(rb"\d+", im.group(1))]
            else:
                idx = [0, _int_key(d, b"Size", 0)]
            nums = []
            for a, c in zip(idx[0::2], idx[1::2]):
                nums.extend(range(a, a + c))
            row = sum(w)
            for r, num in enumerate(nums):
                rec = rows[r * row : (r + 1) * row]
                if len(rec) < row:
                    break
                f = [int.from_bytes(rec[sum(w[:j]) : sum(w[: j + 1])], "big")
                     for j in range(3)]
                typ = f[0] if w[0] else 1
                if typ == 1:
                    entries.append((num, f[1]))
        return entries if found else None

    def _check_xref(self):
        import bisect

        spans = self._stream_spans
        starts = [s for s, _ in spans]

        def in_stream(off):
            k = bisect.bisect_right(starts, off) - 1
            return k >= 0 and spans[k][0] <= off < spans[k][1]

        entries = self._xref_entries()
        usable = bool(entries)
        # The pointers a viewer follows to find the cross-reference data:
        # startxref (every one: each incremental update adds its own), and
        # /Prev and /XRefStm in trailers and xref streams. They must land on
        # an xref table or an xref stream object, and never in stream data.
        for m in _XREF_PTR.finditer(self.data):
            off = int(m.group(1))
            if in_stream(off):
                self.problems.append(
                    "a cross-reference pointer (%s) aims at offset %d, inside "
                    "another object's stream data"
                    % (m.group(0).split()[0].decode("latin-1"), off))
            elif not (_XREF_KW.match(self.data, off)
                      or _OBJ_RE.match(self.data, off)):
                usable = False
        for num, off in entries or ():
            m = _OBJ_RE.match(self.data, off)
            if not m or int(m.group(1)) != num:
                # A stale offset: a viewer notices and rebuilds the table.
                usable = False
            elif in_stream(off):
                # A real "N G obj" for this very number, hidden in stream data
                # and aimed at on purpose.
                self.problems.append(
                    "the cross-reference table places object %d at offset %d, "
                    "inside another object's stream data" % (num, off))
        if not usable and self._skipped:
            # A viewer facing a missing or broken xref rebuilds it by
            # scanning for "N G obj", and may pick up what was skipped here.
            for off, num in sorted(self._skipped.items())[:5]:
                self.problems.append(
                    "object %d at offset %d sits inside stream data and could "
                    "not be parsed, and the cross-reference table is missing "
                    "or broken, so a viewer may use it" % (num, off))

    @property
    def fatal(self):
        """True if there is no document here to speak of."""
        return not self.objects or self.trailer_root not in self.objects

    def all_versions(self):
        """Every object definition in the file, including ones superseded by
        a later definition of the same number."""
        return list(self.objects.values()) + self.shadowed

    # -- reference graph --------------------------------------------------

    def refs_in(self, obj):
        """Indirect references reachable from an object's dictionary/value."""
        out = set()
        b = obj.body
        if obj.dict_s is not None:
            self._collect_refs(b, obj.dict_s, obj.dict_e, out)
        else:
            try:
                self._collect_refs(b, 0, value_end(b, 0), out)
            except PdfError:
                pass
        return out

    def _collect_refs(self, buf, s, e, out):
        s = skip_ws(buf, s)
        if s >= e:
            return
        c = buf[s : s + 1]
        if c == b"<" and buf[s + 1 : s + 2] == b"<":
            try:
                items, _ = dict_items(buf, s)
            except PdfError:
                return
            for _ks, _ke, vs, ve in items:
                self._collect_refs(buf, vs, ve, out)
        elif c == b"[":
            try:
                items, _ = array_items(buf, s)
            except PdfError:
                return
            for vs, ve in items:
                self._collect_refs(buf, vs, ve, out)
        else:
            m = _REF_RE.match(buf, s)
            if m and m.end() <= e:
                out.add(int(re.match(rb"\d+", buf[s:]).group(0)))

    def reachable(self, roots):
        seen = set()
        stack = [r for r in roots if r is not None]
        while stack:
            num = stack.pop()
            if num in seen or num not in self.objects:
                continue
            seen.add(num)
            stack.extend(self.refs_in(self.objects[num]))
        return seen


# --------------------------------------------------------------------------
# key removal
# --------------------------------------------------------------------------


def strip_keys(buf, s, e, keys, removed, drop_pred=None):
    """Rebuild the value in buf[s:e] with unwanted dictionary keys gone.

    A key is dropped if its name (without the leading slash) is in ``keys``,
    or if ``drop_pred(key_bytes, value_bytes)`` returns True -- the latter is
    how value-dependent risks are caught, since an action's danger lives in
    its ``/S`` subtype rather than in the key that points at it.

    Recurses through nested dictionaries and arrays. ``removed`` accumulates
    the names that were dropped.
    """
    s2 = skip_ws(buf, s)
    c = buf[s2 : s2 + 1]
    if c == b"<" and buf[s2 + 1 : s2 + 2] == b"<":
        try:
            items, end = dict_items(buf, s2)
        except PdfError:
            return buf[s:e]
        out = bytearray(b"<<")
        for ks, ke, vs, ve in items:
            key = buf[ks:ke]
            if key[1:] in keys or (drop_pred and drop_pred(key[1:], buf[vs:ve])):
                removed.append(key.decode("latin-1"))
                continue
            out += b" " + key + b" " + strip_keys(
                buf, vs, ve, keys, removed, drop_pred
            )
        out += b" >>"
        return bytes(out) + buf[end:e]
    if c == b"[":
        try:
            items, end = array_items(buf, s2)
        except PdfError:
            return buf[s:e]
        out = bytearray(b"[")
        for vs, ve in items:
            # An array element has no key, but can still be a risky inline
            # action (an action's /Next may be an array of actions) or a
            # reference to an object that is being removed.
            if drop_pred and drop_pred(b"", buf[vs:ve]):
                removed.append("[array element]")
                continue
            out += b" " + strip_keys(buf, vs, ve, keys, removed, drop_pred)
        out += b" ]"
        return bytes(out) + buf[end:e]
    return buf[s:e]


def rewrite_refs(buf, s, e, mapping):
    """Rebuild the value in buf[s:e] with every indirect reference renumbered.

    References to objects missing from ``mapping`` become ``null``, which is
    how a dangling pointer is supposed to read.
    """
    s2 = skip_ws(buf, s)
    c = buf[s2 : s2 + 1]
    if c == b"<" and buf[s2 + 1 : s2 + 2] == b"<":
        try:
            items, end = dict_items(buf, s2)
        except PdfError:
            return buf[s:e]
        out = bytearray(b"<<")
        for ks, ke, vs, ve in items:
            out += b" " + buf[ks:ke] + b" " + rewrite_refs(buf, vs, ve, mapping)
        out += b" >>"
        return bytes(out) + buf[end:e]
    if c == b"[":
        try:
            items, end = array_items(buf, s2)
        except PdfError:
            return buf[s:e]
        out = bytearray(b"[")
        for vs, ve in items:
            out += b" " + rewrite_refs(buf, vs, ve, mapping)
        out += b" ]"
        return bytes(out) + buf[end:e]
    m = _REF_RE.match(buf, s2)
    if m and m.end() <= e:
        old = int(re.match(rb"\d+", buf[s2:]).group(0))
        new = mapping.get(old)
        return b"null" if new is None else b"%d 0 R" % new
    return buf[s:e]


def compact(bodies, *refs):
    """Renumber objects 1..N with no gaps, rewriting every reference.

    Returns (new_bodies, remapped_refs). Avoids having to pad the output with
    placeholder ``null`` objects just to keep numbering intact.
    """
    order = sorted(bodies)
    mapping = {old: i + 1 for i, old in enumerate(order)}
    out = {}
    for old in order:
        obj = Obj(old, 0, bodies[old])
        if obj.dict_s is not None:
            nd = rewrite_refs(obj.body, obj.dict_s, obj.dict_e, mapping)
            body = obj.body[: obj.dict_s] + nd + obj.body[obj.dict_e :]
        else:
            try:
                body = rewrite_refs(obj.body, 0, len(obj.body), mapping)
            except PdfError:
                body = obj.body
        out[mapping[old]] = body
    return out, [mapping.get(r) for r in refs]


def sanitize_object(obj, keys, drop_pred=None):
    """Return (new_body, removed_key_names) for an object."""
    removed = []
    if obj.dict_s is None:
        if obj.problem:
            return obj.body, removed    # callers refuse such documents
        # An array (or other non-dictionary) object can hold dictionaries.
        body = strip_keys(obj.body, 0, len(obj.body), keys, removed, drop_pred)
        return (body if removed else obj.body), removed
    new_dict = strip_keys(obj.body, obj.dict_s, obj.dict_e, keys, removed, drop_pred)
    if not removed:
        return obj.body, removed
    body = obj.body[: obj.dict_s] + new_dict + obj.body[obj.dict_e :]
    return body, removed


# --------------------------------------------------------------------------
# writing
# --------------------------------------------------------------------------


def write_pdf(path, header, bodies, root, info=None):
    """Emit a flat PDF with a classic cross-reference table.

    ``bodies`` maps object number -> body bytes. Numbers absent from the map
    but below the high-water mark are written as ``null`` so that object
    numbering (and therefore every existing reference) stays valid.
    """
    out = bytearray()
    out += header.rstrip() + b"\n"
    out += b"%\xe2\xe3\xcf\xd3\n"

    maxnum = max(bodies) if bodies else 0
    offsets = {}
    for num in range(1, maxnum + 1):
        offsets[num] = len(out)
        body = bodies.get(num)
        if body is None:
            out += b"%d 0 obj\nnull\nendobj\n" % num
        else:
            out += b"%d 0 obj\n" % num + body.strip() + b"\nendobj\n"

    xref_off = len(out)
    size = maxnum + 1
    out += b"xref\n0 %d\n" % size
    out += b"0000000000 65535 f \n"
    for num in range(1, size):
        out += b"%010d 00000 n \n" % offsets[num]

    trailer = bytearray(b"trailer\n<< /Size %d" % size)
    if root is not None:
        trailer += b" /Root %d 0 R" % root
    if info is not None:
        trailer += b" /Info %d 0 R" % info
    trailer += b" >>\n"
    out += trailer
    out += b"startxref\n%d\n%%%%EOF\n" % xref_off

    with open(path, "wb") as fh:
        fh.write(bytes(out))
    return len(out)
