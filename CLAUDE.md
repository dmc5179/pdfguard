# CLAUDE.md

Guidance for AI agents working in this repository. User-facing documentation is in `README.md`.

## Purpose

`pdfguard.py` (PDF) and `docxguard.py` (OOXML) scan documents for what a cross-domain guard would
block and write sanitized copies, so that documents can be moved into an air-gapped environment.

**The real guard cannot be accessed, ever.** Never propose testing against it. Validate changes with
the test suite, the adversarial fixtures and independent tools: poppler (`pdfinfo`, which reports
`JavaScript: yes/no`; `pdfinfo -url`; `pdfdetach -list`; `pdftotext`), `pdftk dump_data`, and greps
for payload strings.

## Hard constraints

- **Python standard library only.** No pikepdf, pypdf, qpdf, lxml or other third-party packages.
  External binaries are optional and only reached through `subprocess`: Ghostscript for the rebuild
  and raster modes, poppler-utils for the text check and tests.
- **Never commit customer documents.** Real sample files live in the parent directory
  (`../*.pdf`, `../*.docx`); tests use them only when present (`skipUnless`).
- **Fail closed.** If the parser cannot account for some bytes, report it (`doc.problems` → a
  CRITICAL `parse-error` finding) rather than skipping them. A false LIKELY BLOCKED costs a user a
  `--mode raster` run; a false CLEAN defeats the purpose of the tool.

## Layout

| File | Role |
|---|---|
| `pdfcore.py` | Minimal PDF parser and rewriter: tokenizer, `Obj`, `Document`, `strip_keys`, `compact`, `write_pdf` |
| `pdfguard.py` | PDF CLI: risk tables (`NAME_RISKS`, `UNCONDITIONAL_KEYS`, `RISKY_ACTION_SUBTYPES`, ...), `scan`, `surgical_clean`, Ghostscript modes, `main` |
| `docxguard.py` | OOXML CLI: risk tables, canonical XML layer (`canonical_xml`, `Package`, `complex_fields`), `scan`, `clean`, `main` |
| `make_test_pdfs.py`, `make_test_docx.py` | Generate malicious fixtures (`evil_flat.pdf`, `evil_objstm.pdf`, `evil.docx`) |
| `tests/` | `unittest` suite; `helpers.py` runs the tools as subprocesses and caches fixtures |

## Commands

```bash
python3 -m unittest discover -s tests -t .      # full suite, about 7 s, must stay green
python3 -m unittest tests.test_evasion          # one module while iterating
python3 pdfguard.py scan --json F.pdf | jq '{verdict, kinds: [.findings[].kind]}'
```

## pdfcore invariants (security-relevant)

Read these before changing `pdfcore.py`. Each one closed a real bypass that has a regression test in
`tests/test_evasion.py`.

1. **Names are canonical.** `Obj._canonicalize` rewrites every name token outside strings and
   streams with `canonical_name` (decode `#xx`, re-escape only the bytes that need it). Every check
   compares canonical names. Never compare names from raw file bytes that have not passed through
   `Obj`, or through `canonical_names` for trailers.
2. **Scan `value_bytes`, not `dict_bytes`.** Objects can be arrays or other non-dictionary values that
   hold risky dictionaries. `strip_keys` also drops array elements for which `drop_pred(b"", value)`
   is true.
3. **Scan every version.** `Document.all_versions()` includes superseded definitions (earlier
   revisions, object-stream copies behind a top-level object), held in `Document.shadowed`. The
   cleaner writes only `Document.objects`.
4. **Record what can't be parsed.** `Obj.problem`, undecodable object streams, a missing catalog and a
   missing `%%EOF` all go into `Document.problems`. `Document.fatal` (no objects or no catalog) makes
   `scan` exit 1. `surgical_clean` refuses any document with problems.
5. **Cross-check the xref.** Objects are found by scanning the raw bytes for `N G obj`, but viewers
   follow the cross-reference data. `_check_xref` reports:
   - an xref entry that lands on a matching `N G obj` inside another object's stream data
   - a `startxref`, `/Prev` or `/XRefStm` pointer that aims into stream data
   - objects skipped inside stream data (`_skipped`) when the xref is missing or broken, since a
     viewer then rebuilds the xref by scanning

   A merely stale offset is not a problem by itself.

## docxguard invariants (security-relevant)

1. **Checks only ever see canonical XML.** `Package` parses every XML part with ElementTree and
   re-serializes it (`canonical_xml`): fixed prefixes for the namespaces in `CANONICAL_NS`, default
   namespace for package parts, double-quoted attributes, decoded character references, no comments
   or DTDs. Regexes may rely on that. Never run a check on raw part bytes.
2. **Which parts are XML is decided by `[Content_Types].xml` first**, then by name, then by the
   XML 1.0 appendix F byte patterns (`looks_like_xml`). A part that should be XML and doesn't parse
   is a problem, never skipped. `clean` writes only canonical XML, and refuses if `pkg.problems`.
3. **Fields are allowlisted.** `complex_fields` joins instruction text across runs (nested fields
   included). Fields outside `SAFE_FIELDS` that aren't in `FIELD_RISK` count as HIGH and get
   neutralized.
4. **Relationships:** a `TargetMode` other than exactly `Internal` is external. Ids are per `.rels`
   part. Targets resolve through `Package.resolve` (absolute, percent-encoded, case-insensitive).
   Code is found by relationship type (`INTERNAL_REL_RISK`), not only by part name.
5. **Attribute values that are URLs or UNC paths** (`attribute_urls`) are findings and are blanked
   by `clean`; VML fetches these without any relationship.

When adding a risk, update `NAME_RISKS` (detection) and the cleaner's key or subtype sets in
`pdfguard.py` together, add a fixture case or an evasion test, and confirm with poppler that the
cleaned output no longer exposes it.

## Testing conventions

- Run tools as subprocesses (`helpers.run`) so exit codes and stderr are what users see.
- Write only to `tempfile` directories.
- Decide a test's expected values from the tool's own `--json` output where possible, rather than
  hard-coding counts.
- When fixing a bypass, add a test that fails on the old code. Check this by running the new test
  against `git archive HEAD` extracted to a temporary directory.
- Rendering thresholds in `test_rebuild_fidelity.py` were measured with poppler 26.01 and Ghostscript
  10.06. Re-measure them if those versions change a lot.

## Status and open items (as of 2026-12-11)

- pdfguard has had two adversarial review rounds by a small model, around 12 probes in total; every
  bypass found is fixed and tested. Not yet probed: action types missing from the risk lists
  (`/GoTo3DView`, `/Named`, `/Hide`, `/Trans`), and xref streams stored inside object streams.
- docxguard has had one adversarial review round (7 probes); its findings are fixed and tested in
  `tests/test_docx_evasion.py`. Not yet probed: xlsx/pptx-specific constructs (`xl/externalLinks`,
  `ppaction://` click actions, OLE in slides), `customXml` data binding, and `w:frameset` in web
  settings.
- Cleaned Office output has been verified with LibreOffice only; nobody has opened one in Word yet.
- `--mode rebuild` changes page 4 of the real RFI sample by 4.2% of pixels at 50 dpi, against at most
  0.2% on the other pages. Not yet investigated; surgical mode is unaffected.
