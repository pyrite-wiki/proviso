"""PDF reading: exact by default, OCR only when there is no text to lose."""


from proviso.core import pdf


def test_text_layer_threshold_is_about_scanned_vs_typed():
    """A scanned page yields a handful of stray glyphs, not zero.

    Thresholding at >0 would treat a cover-page stamp as a readable document.
    """
    assert pdf.TEXT_LAYER_MIN_CHARS > 0
    assert pdf.TEXT_LAYER_MIN_CHARS < 1000


def test_ocr_provenance_marks_text_unverified():
    """OCR text must never be mistaken for verbatim text.

    This beat runs on exact strings -- docket numbers, award IDs, dollar
    figures -- and OCR confuses 0/O, 1/l, 5/S. A wrong identifier archived with
    a SHA-256 looks authoritative, which is the confident-wrong-answer class
    this package exists to prevent.
    """
    import inspect
    src = inspect.getsource(pdf.ocr)
    assert '"ocr": True' in src
    assert '"human_verified": False' in src
    assert "caution" in src


def test_read_prefers_the_text_layer(monkeypatch, tmp_path):
    """OCR is slower and lossy; never use it when exact text is available."""
    monkeypatch.setattr(pdf, "text_layer", lambda p, timeout=120: "x" * 5000)
    called = []
    monkeypatch.setattr(pdf, "ocr", lambda *a, **k: called.append(1) or ("", {}))
    txt, prov = pdf.read(tmp_path / "f.pdf")
    assert prov["source"] == "text-layer"
    assert prov["ocr"] is False
    assert not called, "must not OCR a document that has a text layer"


def test_read_falls_back_to_ocr_only_when_there_is_no_text(monkeypatch, tmp_path):
    monkeypatch.setattr(pdf, "text_layer", lambda p, timeout=120: "  ")
    monkeypatch.setattr(pdf, "ocr", lambda *a, **k: (
        "scanned words", {"ocr": True, "human_verified": False,
                          "pages_ocred": 1, "page_cap": 50, "dpi": 300}))
    txt, prov = pdf.read(tmp_path / "f.pdf")
    assert prov["source"] == "ocr"
    assert prov["ocr"] is True and prov["human_verified"] is False


def test_no_ocr_reports_the_document_as_unread(monkeypatch, tmp_path):
    """Refusing to OCR must not look like an empty document."""
    monkeypatch.setattr(pdf, "text_layer", lambda p, timeout=120: "")
    txt, prov = pdf.read(tmp_path / "f.pdf", allow_ocr=False)
    assert prov["source"] == "none"
    assert prov["ocr"] is False


def test_remote_pdfs_are_decoded_not_grepped_as_binary(monkeypatch, tmp_path, capsys):
    """The PDF guard lived only on the LOCAL branch.

    `extract <pdf-url>` therefore grepped raw binary, matched nothing, and
    reported "100.0% reduction" -- a FALSE ABSENCE in the tool built to prevent
    them. The same file by local path found the passage. Worker-reported on a
    live Kane County records task.
    """
    import proviso.cli as cli
    from proviso.core import pdf as pdfmod

    pdf_bytes = b"%PDF-1.7\n" + b"binary" * 200

    def fake_fetch(url, **kw):
        return (pdf_bytes if kw.get("binary") else "%PDF-1.7\nmangled"), None

    monkeypatch.setattr(cli, "_fetch", fake_fetch, raising=False)
    import proviso.core.http as http
    monkeypatch.setattr(http, "fetch", fake_fetch)
    monkeypatch.setattr(pdfmod, "text_layer",
                        lambda p, timeout=120: "SEC. 11101. AUTHORIZATION " * 40)

    code = cli.main(["extract", "https://example.gov/x.pdf", "--grep", "11101"])
    out = capsys.readouterr().out
    assert code == cli.EXIT_HIT
    assert "PDF text layer" in out, "remote PDF must report its decode source"
    assert "11101" in out, "must find the passage, not grep binary"


def test_remote_pdf_is_refetched_as_bytes(monkeypatch):
    """Re-encoding the decoded text corrupts the PDF -- enough that a file with
    a perfect text layer fell back to OCR. The bytes must come off the wire
    undecoded."""
    import inspect
    from proviso.core import extract
    src = inspect.getsource(extract._extract_target_impl)
    assert "binary=True" in src, "remote PDF path must re-fetch as bytes"


def _make_minimal_pdf(lines: list[str]) -> bytes:
    """Construct a valid single-page ASCII PDF with embedded Helvetica text (zero external deps)."""
    ops = ["BT", "/F1 11 Tf", "72 740 Td", "14 TL"]
    for ln in lines:
        esc = ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        ops.append(f"({esc}) Tj T*")
    ops.append("ET")
    stream = ("\n".join(ops) + "\n").encode("latin1")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for idx, body in enumerate(objs, start=1):
        offsets.append(len(buf))
        buf.extend(f"{idx} 0 obj\n".encode("ascii") + body + b"\nendobj\n")
    xref_off = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n".encode("ascii"))
    return bytes(buf)


def test_pypdf_fallback_extracts_born_digital_pdf_when_pdftotext_missing(tmp_path, monkeypatch):
    """When `pdftotext` is absent, pure-Python `pypdf` extracts exact text with `verbatim_text_layer=True`."""
    lines = [
        "SEC. 11101. CONTRACT AUTHORIZATION 70CDCR26FR0000001 Amount $313,769,023",
        "Federal contractor performance record verbatim identifier verification paragraph.",
        "Additional statutory findings and audit documentation preserved cleanly across lines.",
        "District court filing reference 5:21-cv-02497-EJD under procurement docket review.",
    ]
    p = tmp_path / "contract.pdf"
    p.write_bytes(_make_minimal_pdf(lines))

    monkeypatch.setattr(pdf, "have", lambda tool: False)
    txt, prov = pdf.read(p, allow_ocr=False)
    assert prov["source"] == "text-layer"
    assert prov["backend"] == "pypdf"
    assert prov["ocr"] is False
    assert prov["verbatim_text_layer"] is True
    assert prov["human_verified"] is False
    assert "70CDCR26FR0000001" in txt
    assert "$313,769,023" in txt


def test_pdftotext_preferred_when_available(tmp_path, monkeypatch):
    """`pdftotext` stays the primary text-layer backend when present on PATH."""
    p = tmp_path / "fake.pdf"
    p.write_bytes(b"%PDF-1.4\n")
    called_pypdf = []

    monkeypatch.setattr(pdf, "have", lambda tool: tool == "pdftotext")
    monkeypatch.setattr(pdf, "_pypdf_text_layer", lambda path: called_pypdf.append(path) or "")

    class _Proc:
        returncode = 0
        stdout = ("Verbatim pdftotext output line " * 20).encode("utf-8")
        stderr = b""

    monkeypatch.setattr(pdf.subprocess, "run", lambda *a, **k: _Proc())
    txt, prov = pdf.read(p, allow_ocr=False)
    assert prov["source"] == "text-layer"
    assert prov["backend"] == "pdftotext"
    assert prov["ocr"] is False
    assert prov["verbatim_text_layer"] is True
    assert prov["human_verified"] is False
    assert not called_pypdf


def test_scanned_pdf_without_ocr_binaries_returns_actionable_install_blocker(tmp_path, monkeypatch):
    """Scanned/stub PDF (<200 chars) without OCR binaries fails closed with macOS & Ubuntu hints."""
    p = tmp_path / "stamp.pdf"
    p.write_bytes(_make_minimal_pdf(["STAMP"]))
    monkeypatch.setattr(pdf, "have", lambda tool: False)

    txt, prov, blk = pdf.read_with_outcome(p, str(p), allow_ocr=True)
    assert txt is None and prov is None
    assert blk is not None
    assert "brew install poppler tesseract" in blk.detail
    assert "apt-get install poppler-utils tesseract-ocr" in blk.detail


def test_owner_encrypted_pdf_reads_cleanly_and_user_encrypted_pdf_blocks(tmp_path, monkeypatch):
    """Empty-user-password (owner-locked) PDFs decrypt cleanly; user-password PDFs block."""
    import io
    import pypdf

    raw = _make_minimal_pdf([
        "SEC. 11101. OWNER ENCRYPTED FILING 70CDCR26FR0000001 Amount $313,769,023",
        "Preserves embedded text when permissions are owner-restricted with empty user password.",
        "Must decrypt cleanly without falling back to lossy OCR or failing falsely.",
    ])

    def _encrypt_pdf(user_pw: str, owner_pw: str) -> bytes:
        r = pypdf.PdfReader(io.BytesIO(raw))
        w = pypdf.PdfWriter()
        w.append(r)
        w.encrypt(user_password=user_pw, owner_password=owner_pw, algorithm="RC4-128")
        out = io.BytesIO()
        w.write(out)
        return out.getvalue()

    monkeypatch.setattr(pdf, "have", lambda tool: False)

    owner_only = tmp_path / "owner_locked.pdf"
    owner_only.write_bytes(_encrypt_pdf("", "court-owner-secret"))
    txt, prov, blk = pdf.read_with_outcome(owner_only, str(owner_only), allow_ocr=True)
    assert blk is None
    assert prov["source"] == "text-layer"
    assert prov["backend"] == "pypdf"
    assert prov["verbatim_text_layer"] is True
    assert prov["human_verified"] is False
    assert "70CDCR26FR0000001" in txt

    user_locked = tmp_path / "user_locked.pdf"
    user_locked.write_bytes(_encrypt_pdf("top-secret-password", "owner-secret"))
    txt2, prov2, blk2 = pdf.read_with_outcome(user_locked, str(user_locked), allow_ocr=True)
    assert txt2 is None and prov2 is None
    assert blk2 is not None
    assert blk2.coverage.errored == {"extract": "pdf-read-failed"}
    assert "password-protected" in blk2.detail


def test_read_invokes_mocked_ocr_even_without_system_binaries(monkeypatch, tmp_path):
    monkeypatch.setattr(pdf, "have", lambda tool: False)
    monkeypatch.setattr(pdf, "text_layer", lambda p, timeout=120: "")
    monkeypatch.setattr(pdf, "ocr", lambda *a, **k: (
        "mocked ocr",
        {"ocr": True, "human_verified": False, "pages_ocred": 1, "page_cap": 50, "dpi": 300},
    ))
    txt, prov = pdf.read(tmp_path / "scanned.pdf")
    assert txt == "mocked ocr"
    assert prov["source"] == "ocr"
    assert prov["ocr"] is True
