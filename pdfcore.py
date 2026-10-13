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


def decode_stream(dict_bytes, raw):
    """Best-effort decode of a stream. Returns bytes, or None if not decodable.

    Only the filters that matter for finding hidden structure are handled;
    image codecs are deliberately left alone.
    """
    if b"/Filter" not in dict_bytes:
        return raw
    filters = re.findall(rb"/([A-Za-z0-9]+)Decode", dict_bytes)
    data = raw
    for f in filters:
        if f in (b"Flate", b"Fl"):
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

    __slots__ = ("num", "gen", "body", "dict_s", "dict_e", "stream", "from_objstm")

    def __init__(self, num, gen, body, from_objstm=False):
        self.num = num
        self.gen = gen
        self.body = body
        self.from_objstm = from_objstm
        self.dict_s = None
        self.dict_e = None
        self.stream = None
        self._locate()

    def _locate(self):
        b = self.body
        i = skip_ws(b, 0)
        if b[i : i + 2] == b"<<":
            try:
                self.dict_s = i
                self.dict_e = dict_end(b, i)
            except PdfError:
                self.dict_s = self.dict_e = None
                return
            j = skip_ws(b, self.dict_e)
            if b[j : j + 6] == b"stream":
                j += 6
                if b[j : j + 2] == b"\r\n":
                    j += 2
                elif b[j : j + 1] in (b"\n", b"\r"):
                    j += 1
                end = b.rfind(b"endstream")
                if end > j:
                    self.stream = (j, end)

    @property
    def dict_bytes(self):
        if self.dict_s is None:
            return b""
        return self.body[self.dict_s : self.dict_e]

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


class Document:
    def __init__(self, data):
        self.data = data
        self.objects = {}        # num -> Obj   (last definition wins)
        self.objstm_nums = set()
        self.trailer_root = None
        self.trailer_info = None
        self.encrypted = False
        self.header = data[:9] if data[:5] == b"%PDF-" else b"%PDF-1.7"
        self._parse_top_level()
        self._read_trailers()
        self._expand_objstms()

    # -- parsing ----------------------------------------------------------

    def _parse_top_level(self):
        data = self.data
        for m in _OBJ_RE.finditer(data):
            num, gen = int(m.group(1)), int(m.group(2))
            start = m.end()
            end = self._object_end(start)
            if end is None:
                continue
            # Later definitions (incremental updates) override earlier ones.
            self.objects[num] = Obj(num, gen, data[start:end])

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
            except PdfError:
                continue
            self._absorb_trailer(d)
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
                continue
            n = _int_key(obj.dict_bytes, b"N", 0)
            first = _int_key(obj.dict_bytes, b"First", 0)
            header = data[:first]
            nums = [int(x) for x in re.findall(rb"\d+", header)]
            pairs = list(zip(nums[0::2], nums[1::2]))[:n]
            for idx, (onum, off) in enumerate(pairs):
                s = first + off
                e = first + pairs[idx + 1][1] if idx + 1 < len(pairs) else len(data)
                if onum in self.objects and not self.objects[onum].from_objstm:
                    # A top-level definition of the same number wins.
                    continue
                self.objects[onum] = Obj(onum, 0, data[s:e].strip(), from_objstm=True)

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
        return obj.body, removed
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
