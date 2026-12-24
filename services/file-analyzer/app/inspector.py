"""Static-only File & Attachment Intelligence Engine (PDF, Office, PE Executable, Archives).

Strictly prohibits dynamic execution of untrusted files or VBA macros. Enforces hard input-size
limits and ZIP decompression-ratio guards against zip bombs before parsing.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from collections.abc import Callable
from typing import Any

MAX_FILE_BYTES = 25 * 1024 * 1024  # 25 MB upload safety cap
MAX_UNZIP_TOTAL_BYTES = 40 * 1024 * 1024
MAX_ZIP_EXPANSION_RATIO = 50

_URL_RE = re.compile(r"https?://[^\s<>\"')\]\\]{4,512}", re.IGNORECASE)
_SUSPICIOUS_PE_IMPORTS = frozenset(
    {
        "virtualallocex",
        "writeprocessmemory",
        "createremotethread",
        "ntunmapviewofsection",
        "urldownloadtofilea",
        "urldownloadtofilew",
        "shellexecutea",
        "shellexecutew",
        "winexec",
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "cryptencrypt",
    }
)
_DANGEROUS_PDF_TOKENS = (
    b"/JavaScript",
    b"/JS",
    b"/OpenAction",
    b"/AA",
    b"/Launch",
    b"/EmbeddedFile",
    b"/RichMedia",
)
_KNOWN_BAD_SHA256 = {
    # Standard ANSI EICAR antivirus test string SHA-256 (harmless detection self-test)
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Standard-Test-File",
}


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def detect_magic_type(data: bytes, filename: str = "") -> tuple[str, str]:
    """Identify true MIME & GuardURL category from file magic bytes rather than extension."""
    low_name = (filename or "").strip().lower()
    if data.startswith(b"%PDF-"):
        return "application/pdf", "PDF"
    if data.startswith(b"MZ"):
        return "application/vnd.microsoft.portable-executable", "PE_EXECUTABLE"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "application/vnd.ms-office", "OFFICE"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        if low_name.endswith((".docx", ".xlsx", ".pptx", ".docm", ".xlsm")):
            return "application/vnd.openxmlformats-officedocument", "OFFICE"
        return "application/zip", "ARCHIVE"
    if low_name.endswith((".ps1", ".vbs", ".js", ".hta", ".bat", ".sh")):
        return "text/x-script", "SCRIPT"
    return "application/octet-stream", "OTHER"


def _extract_urls_from_text(text: str, *, limit: int = 40) -> list[str]:
    seen: list[str] = []
    for m in _URL_RE.findall(text or ""):
        clean = m.rstrip(".,;:)")
        if clean not in seen:
            seen.append(clean)
        if len(seen) >= limit:
            break
    return seen


def _analyze_pdf(data: bytes) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    from pypdf import PdfReader

    findings: list[dict[str, Any]] = []
    urls: list[str] = []
    meta: dict[str, Any] = {}

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        meta["page_count"] = len(reader.pages)
        if reader.metadata:
            meta["producer"] = str(reader.metadata.get("/Producer") or "")[:120]
            meta["creator"] = str(reader.metadata.get("/Creator") or "")[:120]
        for page in reader.pages[:25]:
            txt = page.extract_text() or ""
            urls.extend(_extract_urls_from_text(txt))
            annots = page.get("/Annots") or []
            try:
                for ref in annots:
                    obj = ref.get_object()
                    action = obj.get("/A") if isinstance(obj, dict) else None
                    if action and isinstance(action, dict) and action.get("/URI"):
                        urls.append(str(action.get("/URI"))[:512])
            except Exception:  # noqa: BLE001
                pass
    except Exception as exc:  # noqa: BLE001
        findings.append(
            {
                "signal_id": "malformed_pdf_structure",
                "severity": "medium",
                "confidence": 70,
                "evidence": f"PDF parser raised error: {exc.__class__.__name__}",
                "source": "file_analyzer",
            }
        )

    matched_tokens = [tok.decode("ascii") for tok in _DANGEROUS_PDF_TOKENS if tok in data]
    if "/Launch" in matched_tokens:
        findings.append(
            {
                "signal_id": "pdf_launch_action",
                "severity": "critical",
                "confidence": 94,
                "evidence": "PDF embeds /Launch action capable of invoking external commands",
                "source": "file_analyzer",
            }
        )
    if any(t in matched_tokens for t in ("/JavaScript", "/JS")) and "/OpenAction" in matched_tokens:
        findings.append(
            {
                "signal_id": "pdf_autoexec_javascript",
                "severity": "high",
                "confidence": 90,
                "evidence": f"PDF triggers embedded scripts on open: {', '.join(matched_tokens)}",
                "source": "file_analyzer",
            }
        )
    elif any(t in matched_tokens for t in ("/JavaScript", "/JS", "/OpenAction", "/EmbeddedFile")):
        findings.append(
            {
                "signal_id": "pdf_active_content_tokens",
                "severity": "medium",
                "confidence": 75,
                "evidence": f"PDF contains active object markers: {', '.join(matched_tokens)}",
                "source": "file_analyzer",
            }
        )

    dedup_urls = list(dict.fromkeys(urls))[:40]
    meta["dangerous_tokens"] = matched_tokens
    return findings, dedup_urls, meta


def _analyze_office(data: bytes) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    urls: list[str] = []
    meta: dict[str, Any] = {}

    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                total_uncomp = sum(max(0, info.file_size) for info in infos)
                comp_size = max(1, len(data))
                if total_uncomp > MAX_UNZIP_TOTAL_BYTES or (total_uncomp / comp_size) > MAX_ZIP_EXPANSION_RATIO:
                    findings.append(
                        {
                            "signal_id": "office_zip_bomb_rejected",
                            "severity": "critical",
                            "confidence": 96,
                            "evidence": f"Rejected compressed container: uncompressed={total_uncomp}B vs compressed={comp_size}B",
                            "source": "file_analyzer",
                        }
                    )
                    return findings, [], {"zip_bomb_blocked": True}

                names = [info.filename for info in infos]
                meta["entry_count"] = len(names)
                if any("vbaProject.bin" in n for n in names):
                    meta["has_vba_project"] = True
                for info in infos[:150]:
                    if info.file_size > 2_000_000:
                        continue
                    raw_entry = zf.read(info.filename)
                    if info.filename.endswith((".xml", ".rels")):
                        text = raw_entry.decode("utf-8", errors="ignore")
                        urls.extend(_extract_urls_from_text(text))
                        if 'TargetMode="External"' in text and ("attachedTemplate" in text or "oleObject" in text):
                            findings.append(
                                {
                                    "signal_id": "office_remote_template_injection",
                                    "severity": "critical",
                                    "confidence": 93,
                                    "evidence": f"External template/OLE relationship found in {info.filename}",
                                    "source": "file_analyzer",
                                }
                            )
        except zipfile.BadZipFile:
            findings.append(
                {
                    "signal_id": "malformed_office_container",
                    "severity": "medium",
                    "confidence": 68,
                    "evidence": "Invalid ZIP/OOXML structure",
                    "source": "file_analyzer",
                }
            )

    try:
        from oletools.olevba import VBA_Parser

        vbaparser = VBA_Parser("attachment.bin", data=data)
        try:
            if vbaparser.detect_vba_macros():
                meta["macros_detected"] = True
                macro_kinds: list[str] = []
                for kw_type, keyword, desc in vbaparser.analyze_macros() or []:
                    macro_kinds.append(f"{kw_type}:{keyword}")
                suspicious_kws = [k for k in macro_kinds if k.startswith(("AutoExec:", "Suspicious:"))]
                if suspicious_kws:
                    findings.append(
                        {
                            "signal_id": "office_suspicious_vba_macro",
                            "severity": "high",
                            "confidence": 91,
                            "evidence": f"VBA macro triggers/APIs: {', '.join(suspicious_kws[:6])}",
                            "source": "file_analyzer",
                        }
                    )
                else:
                    findings.append(
                        {
                            "signal_id": "office_vba_macros_present",
                            "severity": "medium",
                            "confidence": 75,
                            "evidence": "Document contains embedded VBA macro code",
                            "source": "file_analyzer",
                        }
                    )
        finally:
            vbaparser.close()
    except Exception:  # noqa: BLE001
        pass

    return findings, list(dict.fromkeys(urls))[:40], meta


def _analyze_pe(data: bytes) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    import pefile

    findings: list[dict[str, Any]] = []
    meta: dict[str, Any] = {}
    try:
        pe = pefile.PE(data=data, fast_load=False)
        try:
            sections = []
            high_entropy_secs = []
            for sec in getattr(pe, "sections", []):
                sec_name = sec.Name.rstrip(b"\x00").decode("ascii", errors="ignore")
                ent = round(_shannon_entropy(sec.get_data()), 3)
                sections.append({"name": sec_name, "entropy": ent, "size": int(sec.SizeOfRawData)})
                if ent >= 7.2 and sec.SizeOfRawData > 512:
                    high_entropy_secs.append(f"{sec_name}({ent})")
            meta["sections"] = sections[:12]

            imported_hits: list[str] = []
            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
                for imp in entry.imports:
                    if imp.name:
                        iname = imp.name.decode("ascii", errors="ignore").lower()
                        if iname in _SUSPICIOUS_PE_IMPORTS:
                            imported_hits.append(iname)
            meta["suspicious_imports"] = sorted(set(imported_hits))

            if high_entropy_secs:
                findings.append(
                    {
                        "signal_id": "pe_high_entropy_packed_section",
                        "severity": "high",
                        "confidence": 82,
                        "evidence": f"Packed/encrypted PE sections detected: {', '.join(high_entropy_secs[:4])}",
                        "source": "file_analyzer",
                    }
                )
            if imported_hits:
                findings.append(
                    {
                        "signal_id": "pe_process_injection_or_downloader_apis",
                        "severity": "high",
                        "confidence": 86,
                        "evidence": f"Suspicious Windows API imports: {', '.join(sorted(set(imported_hits))[:6])}",
                        "source": "file_analyzer",
                    }
                )
        finally:
            pe.close()
    except Exception as exc:  # noqa: BLE001
        findings.append(
            {
                "signal_id": "malformed_pe_header",
                "severity": "medium",
                "confidence": 65,
                "evidence": f"PE header parse error: {exc.__class__.__name__}",
                "source": "file_analyzer",
            }
        )
    return findings, meta


def analyze_file_bytes(
    data: bytes,
    *,
    filename: str = "upload.bin",
    url_scorer: Callable[[str], dict[str, Any]] | None = None,
    hash_reputation_lookup: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """Run bounded static malware & phishing analysis over raw file bytes."""
    if not data:
        raise ValueError("Uploaded file is empty")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)}MB safety limit")

    sha256_hex = hashlib.sha256(data).hexdigest()
    mime, category = detect_magic_type(data, filename)
    findings: list[dict[str, Any]] = []
    extracted_urls: list[str] = []
    metadata: dict[str, Any] = {"overall_entropy": round(_shannon_entropy(data[:65536]), 3)}

    if sha256_hex in _KNOWN_BAD_SHA256:
        findings.append(
            {
                "signal_id": "known_malware_hash_match",
                "severity": "critical",
                "confidence": 99,
                "evidence": f"Matched known signature hash ({_KNOWN_BAD_SHA256[sha256_hex]})",
                "source": "file_analyzer",
            }
        )
    elif hash_reputation_lookup is not None:
        ext_rep = hash_reputation_lookup(sha256_hex)
        if ext_rep and ext_rep.get("malicious"):
            findings.append(
                {
                    "signal_id": "external_hash_reputation_hit",
                    "severity": "critical",
                    "confidence": 95,
                    "evidence": f"Hash hit on {ext_rep.get('provider', 'feed')}",
                    "source": str(ext_rep.get("provider", "external_feed")),
                }
            )

    if category == "PDF":
        f, u, m = _analyze_pdf(data)
        findings.extend(f)
        extracted_urls.extend(u)
        metadata.update(m)
    elif category == "OFFICE":
        f, u, m = _analyze_office(data)
        findings.extend(f)
        extracted_urls.extend(u)
        metadata.update(m)
    elif category == "ARCHIVE":
        # Safe ZIP-bomb & URL inspection inside plain ZIP archives
        _, u, m = _analyze_office(data)
        findings.extend(_)
        extracted_urls.extend(u)
        metadata.update(m)
    elif category == "PE_EXECUTABLE":
        f, m = _analyze_pe(data)
        findings.extend(f)
        metadata.update(m)
    elif category == "SCRIPT":
        text = data[:1_000_000].decode("utf-8", errors="ignore")
        extracted_urls.extend(_extract_urls_from_text(text))
        if any(k in text.lower() for k in ("powershell -enc", "frombase64string", "wscript.shell", "invoke-webrequest")):
            findings.append(
                {
                    "signal_id": "suspicious_script_dropper_pattern",
                    "severity": "high",
                    "confidence": 85,
                    "evidence": "Script contains encoded payload or remote download/exec primitive",
                    "source": "file_analyzer",
                }
            )

    # Correlate extracted embedded URLs with caller's GuardURL scanner if provided
    embedded_url_assessments: list[dict[str, Any]] = []
    if url_scorer and extracted_urls:
        for url in extracted_urls[:15]:
            res = url_scorer(url)
            embedded_url_assessments.append({"url": url, **res})
            v = str(res.get("verdict") or "").upper()
            if v in {"PHISHING", "MALICIOUS", "BLOCKED"}:
                findings.append(
                    {
                        "signal_id": "embedded_malicious_url",
                        "severity": "critical",
                        "confidence": 92,
                        "evidence": f"Embedded URL flagged {v}: {url[:140]}",
                        "source": "url_correlation",
                    }
                )

    weights = {"critical": 50, "high": 30, "medium": 18, "low": 8}
    score = min(100, sum(weights.get(str(f["severity"]), 0) for f in findings))
    verdict = "MALICIOUS" if score >= 80 else ("SUSPICIOUS" if score >= 40 else "BENIGN")

    return {
        "filename": filename[:180],
        "sha256": sha256_hex,
        "size_bytes": len(data),
        "detected_mime": mime,
        "file_category": category,
        "verdict": verdict,
        "risk_score": score,
        "findings": findings,
        "extracted_urls": extracted_urls,
        "embedded_url_assessments": embedded_url_assessments,
        "metadata": metadata,
    }
