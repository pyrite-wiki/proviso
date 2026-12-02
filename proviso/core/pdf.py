"""PDF text, with OCR as an explicit last resort.

Most documents on this domain -- court filings, procurement records, the Federal
Register -- carry a real text layer. `pdftotext` returns it exactly, in
milliseconds. OCR is slower and LOSSY in the one way that matters here: this
work runs on exact strings (`15JA5426P00000137`, `5:21-cv-02497-EJD`,
`$313,769,023`), and Tesseract confuses 0/O, 1/l, 5/S and drops digits in
tables. A silently OCR'd docket number that is one character wrong is exactly
the confident-wrong-answer class this package exists to prevent -- and it would
be archived with a SHA-256, looking authoritative.

So the rule is: extract the text layer. Fall back to OCR ONLY when there is no
text layer to lose -- a scanned document -- and when that happens, say so
loudly and mark every downstream artifact `ocr: true, verbatim_text_layer: false`
(with deprecated `human_verified: false` kept for one release).

The scanned case is real, not hypothetical: the corpus records scanned Illinois
State Police PDFs as a live blocker.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

#: Below this many characters of extracted text, a PDF is treated as scanned.
#: A text-layer PDF yields thousands; a scanned one yields a handful of stray
#: glyphs from cover pages or stamps, not zero.
TEXT_LAYER_MIN_CHARS = 200


_INSTALL_OCR_HINT = (
    "Install OCR binaries — macOS: `brew install poppler tesseract` | "
    "Debian/Ubuntu: `sudo apt-get install poppler-utils tesseract-ocr`."
)


class PdfToolMissing(RuntimeError):
    """A required binary or library is not installed."""


class PdfReadFailed(RuntimeError):
    """The text layer could not be read -- which is not the same as there being none."""


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def have_pypdf() -> bool:
    import importlib.util
    return importlib.util.find_spec("pypdf") is not None


def active_text_backend() -> str | None:
    if have("pdftotext"):
        return "pdftotext"
    if have_pypdf():
        return "pypdf"
    return None


def _pypdf_text_layer(path: Path) -> str:
    """Extract embedded PDF text layer via pure-Python `pypdf`."""
    import logging
    import warnings
    try:
        import pypdf
        from pypdf.errors import PyPdfError
    except ImportError as e:
        raise PdfToolMissing(
            "Neither `pdftotext` (poppler) nor Python package `pypdf` is installed. "
            "Install `pypdf` (`pip install pypdf`) or poppler (`brew install poppler` / "
            "`sudo apt-get install poppler-utils`)."
        ) from e

    logging.getLogger("pypdf").setLevel(logging.ERROR)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            reader = pypdf.PdfReader(str(path), strict=False)
            if reader.is_encrypted:
                try:
                    dec_res = reader.decrypt("")
                except Exception as dec_err:
                    raise PdfReadFailed(
                        f"{path.name} is encrypted and could not be decrypted ({dec_err}). "
                        "The document was NOT read."
                    ) from dec_err
                if not dec_res:
                    raise PdfReadFailed(
                        f"{path.name} is password-protected; embedded text cannot be read."
                    )
            pages_txt: list[str] = []
            for page in reader.pages:
                try:
                    txt = page.extract_text(extraction_mode="layout")
                except Exception:
                    txt = page.extract_text()
                pages_txt.append(txt or "")
            return "\f".join(pages_txt)
    except (PdfReadFailed, PdfToolMissing):
        raise
    except (PyPdfError, OSError, ValueError, KeyError, IndexError, TypeError, RecursionError) as e:
        raise PdfReadFailed(
            f"pypdf could not parse {path.name} ({type(e).__name__}: {e}). "
            "The PDF stream is corrupt or unsupported; this is NOT an empty document."
        ) from e


def text_layer(path: Path, timeout: int = 120) -> str:
    """Extract the embedded text layer. Exact, fast, lossless."""
    if not have("pdftotext"):
        return _pypdf_text_layer(path)
    try:
        r = subprocess.run(["pdftotext", "-layout", str(path), "-"],
                           capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        # A timeout is a FAILURE to read, not an empty text layer. Returning ""
        # here made read() conclude "scanned document" and OCR the first 50
        # pages of a large PDF that had a perfect text layer -- a lossy, capped
        # read presented as the document, and a grep over it as a negative.
        raise PdfReadFailed(
            f"pdftotext timed out after {timeout}s on {path.name}. The text layer "
            "was NOT read; this says nothing about what the document contains."
        ) from e
    if r.returncode != 0 and not r.stdout.strip():
        err_detail = r.stderr.decode("utf-8", errors="replace").strip()
        raise PdfReadFailed(
            f"pdftotext failed on {path.name} (exit {r.returncode}"
            + (f": {err_detail}" if err_detail else "")
            + "). The document was NOT read."
        )
    return r.stdout.decode("utf-8", errors="replace")


def ocr(path: Path, max_pages: int = 50, dpi: int = 300,
        timeout: int = 900) -> tuple[str, dict]:
    """Rasterise and OCR. Returns (text, provenance).

    Capped at `max_pages` because OCR is slow and a worker waiting ten minutes
    on a 400-page exhibit is a worse outcome than a partial read it knows is
    partial. The cap is reported, never silent.
    """
    for tool in ("pdftoppm", "tesseract"):
        if not have(tool):
            raise PdfToolMissing(
                f"{tool} not found. Install: brew install poppler tesseract")

    pages_done = 0
    chunks: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        try:
            subprocess.run(
                ["pdftoppm", "-r", str(dpi), "-png", "-l", str(max_pages),
                 str(path), str(tmp / "pg")],
                capture_output=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            pass
        for img in sorted(tmp.glob("pg*.png")):
            try:
                r = subprocess.run(["tesseract", str(img), "-", "-l", "eng"],
                                   capture_output=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                continue
            chunks.append(r.stdout.decode("utf-8", errors="replace").rstrip("\f"))
            pages_done += 1

    return "\f".join(chunks), {
        "ocr": True,
        "verbatim_text_layer": False,
        # Deprecated (kept for one release for backward compatibility): no human verified this.
        "human_verified": False,
        "engine": "tesseract",
        "dpi": dpi,
        "pages_ocred": pages_done,
        "page_cap": max_pages,
        "truncated": pages_done >= max_pages,
        "caution": ("OCR text is NOT verbatim. Confirm every identifier, docket "
                    "number, and dollar figure against the page image before "
                    "citing -- 0/O, 1/l and 5/S are routinely confused."),
    }


def read(path: Path, allow_ocr: bool = True, max_pages: int = 50):
    """Return (text, provenance).

    provenance['source'] is 'text-layer' or 'ocr'. `verbatim_text_layer` is
    True only when embedded PDF text was read directly and False for OCR or
    unread PDFs. `human_verified` is deprecated (kept for one release for
    backward compatibility) and is always False because no human verified the
    extracted text.
    """
    backend = active_text_backend() or "custom"
    txt = text_layer(path)
    if len(txt.strip()) >= TEXT_LAYER_MIN_CHARS:
        return txt, {
            "source": "text-layer",
            "backend": backend,
            "ocr": False,
            "verbatim_text_layer": True,
            # Deprecated (kept for one release for backward compatibility): no human verified this.
            "human_verified": False,
            "chars": len(txt),
        }

    prov = {
        "source": "none",
        "backend": backend,
        "ocr": False,
        "verbatim_text_layer": False,
        # Deprecated (kept for one release for backward compatibility): no human verified this.
        "human_verified": False,
        "text_layer_chars": len(txt.strip()),
    }
    if not allow_ocr:
        return txt, prov

    try:
        ocr_txt, ocr_prov = ocr(path, max_pages=max_pages)
    except PdfToolMissing as exc:
        missing_ocr = [t for t in ("pdftoppm", "tesseract") if not have(t)]
        if missing_ocr:
            raise PdfToolMissing(
                f"Scanned/image-only PDF ({prov['text_layer_chars']} embedded text chars < "
                f"{TEXT_LAYER_MIN_CHARS} threshold via {backend}), and OCR binary "
                f"{', '.join(missing_ocr)} is not installed. {_INSTALL_OCR_HINT}"
            ) from exc
        raise
    prov.update(ocr_prov)
    prov["source"] = "ocr"
    prov["verbatim_text_layer"] = False
    prov["human_verified"] = False
    return ocr_txt, prov


def read_with_outcome(path: Path, target: str, allow_ocr: bool = True,
                      max_pages: int = 50, label: str = ""):
    """Decode a PDF for `extract`: returns `(text, provenance, blocker_or_None)`."""
    import sys
    from .results import AccessBlocker, Blocker, Coverage

    def _blocker(tag: str, detail: str):
        return AccessBlocker(
            query=target,
            coverage=Coverage(queried=["extract"], errored={"extract": tag}),
            mechanism=Blocker.SERVER_ERROR,
            url=target,
            detail=detail,
        )

    try:
        raw, prov = read(path, allow_ocr=allow_ocr, max_pages=max_pages)
    except PdfToolMissing as e:
        return None, None, _blocker("missing-tool", str(e))
    except PdfReadFailed as e:
        return None, None, _blocker("pdf-read-failed", str(e))

    if prov["source"] == "none":
        return None, None, _blocker(
            "no-text-layer",
            f"Scanned PDF: only {prov['text_layer_chars']} characters of "
            "text layer. OCR was disabled (--no-ocr). Re-run without it "
            "to read this, and treat the result as unverified.",
        )

    if prov["source"] == "ocr" and not raw.strip():
        return None, None, _blocker(
            "no-text",
            f"No text layer ({prov['text_layer_chars']} chars) and OCR of "
            f"{prov['pages_ocred']} page(s) produced no text. The document was "
            "NOT read; this says nothing about what it contains.",
        )

    if prov["source"] == "ocr":
        print(
            f"proviso: {label + ' had ' if label else ''}NO TEXT LAYER "
            f"({prov['text_layer_chars']} chars) -- fell back to OCR. "
            f"{prov['pages_ocred']} page(s) at {prov['dpi']}dpi"
            + (f", TRUNCATED at the {prov['page_cap']}-page cap" if prov.get("truncated") else "")
            + ".\n  This text is NOT verbatim and has NOT been human-verified. "
              "Confirm every identifier, docket number and dollar figure against "
              "the page image before citing.",
            file=sys.stderr,
        )
    return raw, prov, None
