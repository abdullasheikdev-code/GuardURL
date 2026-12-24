"""Phase 7 static File & Attachment Intelligence tests (PDF, Office, PE, Zip-bomb, URL correlation)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import struct
import sys
import zipfile
from pathlib import Path

import pytest
from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

ROOT = Path(__file__).resolve().parents[2]
FA_APP = ROOT / "services" / "file-analyzer" / "app"

if "gu_fa_pkg" not in sys.modules:
    _sp = importlib.util.spec_from_file_location(
        "gu_fa_pkg", FA_APP / "__init__.py", submodule_search_locations=[str(FA_APP)]
    )
    assert _sp and _sp.loader
    _pkg = importlib.util.module_from_spec(_sp)
    sys.modules["gu_fa_pkg"] = _pkg
    _sp.loader.exec_module(_pkg)

_ins_spec = importlib.util.spec_from_file_location("gu_fa_pkg.inspector", FA_APP / "inspector.py")
assert _ins_spec and _ins_spec.loader
_ins_mod = importlib.util.module_from_spec(_ins_spec)
sys.modules["gu_fa_pkg.inspector"] = _ins_mod
_ins_spec.loader.exec_module(_ins_mod)
MAX_FILE_BYTES = _ins_mod.MAX_FILE_BYTES
analyze_file_bytes = _ins_mod.analyze_file_bytes


def _make_pdf_bytes(*, embedded_uri: str | None = None, inject_js_openaction: bool = False) -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    if embedded_uri:
        annot = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Annot"),
                NameObject("/Subtype"): NameObject("/Link"),
                NameObject("/Rect"): ArrayObject(),
                NameObject("/A"): DictionaryObject(
                    {
                        NameObject("/S"): NameObject("/URI"),
                        NameObject("/URI"): TextStringObject(embedded_uri),
                    }
                ),
            }
        )
        writer.pages[0][NameObject("/Annots")] = ArrayObject([writer._add_object(annot)])
    buf = io.BytesIO()
    writer.write(buf)
    raw = buf.getvalue()
    if inject_js_openaction:
        # Append safe synthetic PDF active tokens to raw object stream for static token check
        raw = raw + b"\n% /OpenAction /JavaScript synthetic-static-probe\n"
    return raw


def _make_docx_bytes(*, remote_template_url: str | None = None, bomb_filler: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        if remote_template_url:
            zf.writestr(
                "word/_rels/settings.xml.rels",
                f'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="{remote_template_url}" TargetMode="External"/></Relationships>',
            )
        if bomb_filler:
            zf.writestr("word/huge.xml", b"A" * 6_000_000)
    return buf.getvalue()


def test_pdf_extracts_embedded_url_flags_openaction_js_and_correlates_url_verdict() -> None:
    pdf_bytes = _make_pdf_bytes(
        embedded_uri="https://paypal-verify-login.xyz/auth",
        inject_js_openaction=True,
    )
    res = analyze_file_bytes(
        pdf_bytes,
        filename="invoice.pdf",
        url_scorer=lambda u: {"verdict": "PHISHING", "risk_score": 96} if "paypal-verify" in u else {"verdict": "BENIGN", "risk_score": 4},
    )
    assert res["file_category"] == "PDF"
    assert "https://paypal-verify-login.xyz/auth" in res["extracted_urls"]
    sigs = {f["signal_id"] for f in res["findings"]}
    assert "pdf_autoexec_javascript" in sigs
    assert "embedded_malicious_url" in sigs
    assert res["verdict"] == "MALICIOUS"


def test_clean_pdf_remains_benign() -> None:
    clean_pdf = _make_pdf_bytes(embedded_uri="https://docs.python.org/3/")
    res = analyze_file_bytes(clean_pdf, filename="guide.pdf")
    assert res["verdict"] == "BENIGN"
    assert res["risk_score"] == 0


def test_office_detects_remote_template_injection_and_blocks_zip_bombs() -> None:
    evil_docx = _make_docx_bytes(remote_template_url="https://drop.evil-template.xyz/stage2.dotm")
    res = analyze_file_bytes(evil_docx, filename="bonus.docx")
    assert res["file_category"] == "OFFICE"
    assert any(f["signal_id"] == "office_remote_template_injection" for f in res["findings"])
    assert "https://drop.evil-template.xyz/stage2.dotm" in res["extracted_urls"]

    # High compression ratio ZIP bomb must be rejected before full decompression
    bomb_docx = _make_docx_bytes(bomb_filler=True)
    res_bomb = analyze_file_bytes(bomb_docx, filename="compressed_bomb.docx")
    assert any(f["signal_id"] == "office_zip_bomb_rejected" for f in res_bomb["findings"])


def test_eicar_hash_and_pe_magic_and_size_limit() -> None:
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    res_eicar = analyze_file_bytes(eicar, filename="eicar.com")
    assert res_eicar["sha256"] == hashlib.sha256(eicar).hexdigest()
    assert res_eicar["verdict"] in {"SUSPICIOUS", "MALICIOUS"}

    # Minimal PE header check ensures safe pefile failure handling without crashes
    pe_stub = b"MZ" + struct.pack("<60sI", b"\x00" * 60, 0x80) + b"\x00" * 80
    res_pe = analyze_file_bytes(pe_stub, filename="sample.exe")
    assert res_pe["file_category"] == "PE_EXECUTABLE"

    with pytest.raises(ValueError, match="safety limit"):
        analyze_file_bytes(b"A" * (MAX_FILE_BYTES + 1), filename="huge.bin")


def test_migration_003_file_intelligence_sql_enforces_rls() -> None:
    sql = (ROOT / "infra" / "docker" / "migrations" / "003_file_intelligence.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS file_reports" in sql
    assert "FORCE ROW LEVEL SECURITY" in sql
    assert "TO guardurl_app" in sql
