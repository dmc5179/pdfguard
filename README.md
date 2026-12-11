# pdfguard

Two command-line tools that check a document for the constructs a cross-domain guard is likely to
reject, and write a sanitized copy that should pass:

- **`pdfguard.py`** for PDF files
- **`docxguard.py`** for Office Open XML files (`.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, `.pptm`,
  `.dotx`, `.dotm`, `.xltx`, `.potx`)

The goal is to get documents through a guard into an air-gapped environment without losing their
content. Both tools use only the Python standard library.

## Requirements

- Python 3.8 or later (tested with 3.14)
- Optional, for `pdfguard.py`:
  - Ghostscript (`gs`): needed for `--mode rebuild` and `--mode raster`
  - poppler-utils (`pdftotext`): adds a check for URLs printed in the page text
- Optional, for the test suite: `pdftk`, `pdftoppm`, `pdfinfo` and `zip`. Tests that need a missing
  tool are skipped.

## Quick start

```bash
# Check a file and print a report.
python3 pdfguard.py scan report.pdf
python3 docxguard.py scan report.docx

# Write a sanitized copy. The tool rescans the copy and reports the before/after verdicts.
python3 pdfguard.py clean report.pdf -o report.clean.pdf
python3 docxguard.py clean report.docx -o report.clean.docx
```

Without `-o`, the output goes next to the input as `NAME.clean.EXT`. An existing output file is never
overwritten unless you pass `--force`, and the input file is never overwritten.

## Verdicts

Every finding has a severity. The verdict comes from the worst one:

| Verdict | Worst finding | Meaning |
|---|---|---|
| `LIKELY BLOCKED` | CRITICAL | Active content, an external fetch on open, an embedded file, or content the parser could not read |
| `AT RISK` | HIGH | External links, interactive form machinery, review residue |
| `PROBABLY OK` | MEDIUM | Minor structural or metadata issues only |
| `CLEAN` | INFO or nothing | Nothing a guard is likely to object to |

INFO findings never affect the verdict. For example, a URL printed as ordinary text on a page stays
in the document, because removing it would change what the reader sees.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing at or above the `--fail-on` level (scan), or a clean output (clean) |
| 1 | Error: the input is missing, unreadable, the wrong type, encrypted, or too damaged to parse |
| 2 | Findings at or above `--fail-on` (scan), or CRITICAL/HIGH findings left in the output (clean) |
| 130 | Interrupted (Ctrl-C) |

`scan --fail-on LEVEL` sets the lowest severity that produces exit code 2. `LEVEL` is `critical`,
`high` (the default), `medium`, `any` or `never`.

## pdfguard.py

```
pdfguard.py scan  FILE.pdf [--json] [-v] [--fail-on LEVEL]
pdfguard.py clean FILE.pdf [-o OUT.pdf] [--mode surgical|rebuild|raster] [--dpi N]
                           [--keep-annots] [--keep-metadata] [--no-verify] [--force] [-q] [--json]
```

### What it finds

- **Active content:** JavaScript, Launch, SubmitForm and ImportData actions, XFA forms, rich media,
  3D, movies and sounds, OpenAction and additional-action (`/AA`) event hooks
- **References that leave the document:** URI links, remote go-to actions, file specifications, UNC
  paths, embedded files and portfolios
- **Form machinery:** AcroForm, widget annotations, signature flags
- **Hiding places:** compressed object streams (decoded and scanned), incremental updates that keep
  old revisions, objects no page refers to, data after the final `%%EOF`, XMP metadata and the
  document information dictionary
- **Content the parser could not read:** reported as a CRITICAL `parse-error` finding rather than
  ignored (see [Security model](#security-model))

### Cleaning modes

| Mode | How it works | Keeps | Loses |
|---|---|---|---|
| `surgical` (default) | Removes risky keys, actions, annotations and metadata from the object graph, then rewrites the file. Page content, fonts and images are copied byte for byte. | Pixel-identical pages, selectable text, tagged-PDF accessibility | Links, form fields, attachments, metadata |
| `rebuild` | Re-renders the document through Ghostscript's `pdfwrite`, then runs a surgical pass on the result | Selectable text, close visual match | Tagged-PDF structure; small rendering differences are possible |
| `raster` | Converts every page to an image with Ghostscript (`--dpi`, default 200) | Appearance | All text, which can no longer be selected or searched |

`surgical` refuses a file that has a `parse-error`, because it would copy parts of the file it has
not inspected. Use `--mode raster` for such files.

Use `--keep-annots` to keep annotations while still removing their actions. Use `--keep-metadata`
to keep the document information dictionary. Encrypted PDFs must be decrypted first, for example
with `pdftk in.pdf input_pw PASSWORD output decrypted.pdf`.

## docxguard.py

```
docxguard.py scan  FILE.docx [--json] [-v] [--fail-on LEVEL]
docxguard.py clean FILE.docx [-o OUT.docx] [--no-verify] [--force] [-q] [--json]
```

An OOXML file is a zip archive of XML parts. docxguard checks the three ways such a file can reach
the network, plus code and review residue:

- **External relationships** (`TargetMode="External"`): remote templates, images, OLE links, frames,
  subdocuments, external workbook links, hyperlinks
- **Field codes:** `DDE`/`DDEAUTO`, `INCLUDEPICTURE`, `INCLUDETEXT`, `LINK`, `IMPORT`, `HYPERLINK`,
  `MACROBUTTON` and others
- **Settings:** attached templates, mail-merge data sources
- **Code and binaries:** VBA projects, ActiveX controls, embedded OLE objects, executables inside the
  archive
- **Review residue and metadata:** tracked changes, comments, `altChunk` imports, and document
  properties (author, company, manager and so on)
- **Archive tricks:** zip entries with absolute paths or `..` path traversal

`clean` removes external relationships, removes the link from external hyperlinks while keeping
their text, blanks the instructions of risky fields while keeping the text they display, accepts all
tracked changes, deletes comments, drops macros, ActiveX, OLE objects, executables and thumbnails,
and empties the identifying document properties.

Legacy binary Office files (`.doc`, `.xls`, `.ppt`) are rejected; save them as OOXML first.
Password-protected files are rejected too.

## JSON output

`scan --json` prints the verdict, the findings (severity, kind, detail and samples) and, for PDFs,
the external URIs found. `clean --json` prints the before and after verdicts and any CRITICAL or
HIGH findings left in the output. Both are suitable for scripts and CI.

## Security model

- **The real guard has never been tested against.** It sits on the air-gapped side and can't be
  reached. The verdicts are this tool's estimate of what a typical guard blocks, based on the
  constructs listed above. A CLEAN verdict is not a guarantee that a particular guard will accept
  the file.
- **pdfguard fails closed.** Anything it cannot account for is reported as a `parse-error`, not
  skipped:
  - a corrupt or truncated object
  - an object stream it cannot decode
  - a missing `%%EOF`
  - a cross-reference table or pointer that aims into another object's stream data

  As a result an unusual but harmless file may be reported LIKELY BLOCKED. `--mode raster` still
  produces a clean copy of such a file.
- **pdfguard has had two adversarial review rounds.** Each bypass found is fixed and covered by
  `tests/test_evasion.py`: hex-escaped names, payloads in array objects, superseded object versions,
  objects hidden in stream data and reached through the cross-reference data. A limited review is
  not proof that no bypass is left.
- **docxguard normalizes every XML part before checking it.** Each part is parsed and re-serialized
  in one canonical spelling, so namespace prefixes, default namespaces, Strict OOXML, quoting and
  character references can't hide anything. What counts as XML is decided by the package's content
  types, as Word does. Field instructions are joined across runs, and fields not on a known-benign
  list are neutralized. Duplicate zip entries, malformed XML, DTDs and unreadable entries are
  `parse-error`s, and `clean` refuses such files. docxguard has had one adversarial review round;
  its findings are fixed and covered by `tests/test_docx_evasion.py`.
- **Cleaned Office files have been checked with LibreOffice, not Microsoft Word.** Every XML part is
  rewritten. The output opens in LibreOffice with identical text, and the namespace declarations
  Word needs for `mc:Ignorable` are kept, but open one cleaned file in Word before relying on it.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

The suite (92 tests, about 10 seconds) generates malicious fixtures with `make_test_pdfs.py` and
`make_test_docx.py` in a temporary directory. It covers error handling, CLI flags, scan → clean →
rescan pipelines, rebuild and surgical rendering fidelity, and the evasion regressions. A few tests
use real sample documents if they are present in the parent directory; they are skipped otherwise,
and the samples are not part of the repository.

To generate the fixtures yourself:

```bash
python3 make_test_pdfs.py OUTDIR    # evil_flat.pdf, evil_objstm.pdf
python3 make_test_docx.py OUTDIR    # evil.docx
```
