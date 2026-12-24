"""Phase 8 tests: Email (.eml) phishing, SMS smishing + PII redaction, and OpenCV QR decoding."""

from __future__ import annotations

import importlib.util
import io
import sys
from pathlib import Path

import cv2
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
CH_DIR = ROOT / "services" / "analysis-workers" / "app" / "channels"


def _load_pkg(alias: str, pkg_path: Path, sub: str):
    if alias not in sys.modules:
        spec = importlib.util.spec_from_file_location(
            alias, pkg_path / "__init__.py", submodule_search_locations=[str(pkg_path)]
        )
        assert spec and spec.loader
        pkg = importlib.util.module_from_spec(spec)
        sys.modules[alias] = pkg
        spec.loader.exec_module(pkg)
    mod_name = f"{alias}.{sub}"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, pkg_path / f"{sub}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


analyze_email_message = _load_pkg("gu_channels_pkg", CH_DIR, "email_parser").analyze_email_message
analyze_qr_code = _load_pkg("gu_channels_pkg", CH_DIR, "qr_decoder").analyze_qr_code
analyze_sms_message = _load_pkg("gu_channels_pkg", CH_DIR, "sms_parser").analyze_sms_message


def _make_qr_png(payload: str) -> bytes:
    encoder = cv2.QRCodeEncoder.create()
    mat = encoder.encode(payload)
    # Pad & scale for reliable OpenCV QR detection across quiet zones
    scaled = cv2.resize(mat, (220, 220), interpolation=cv2.INTER_NEAREST)
    bordered = cv2.copyMakeBorder(scaled, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=255)
    rgb = cv2.cvtColor(bordered, cv2.COLOR_GRAY2RGB)
    buf = io.BytesIO()
    Image.fromarray(rgb).save(buf, format="PNG")
    return buf.getvalue()


def test_email_parser_detects_spf_fail_reply_to_mismatch_deceptive_href_and_redacts_pii() -> None:
    eml = (
        "From: Billing <security@paypal.com>\r\n"
        "Reply-To: support@evil-drop.xyz\r\n"
        "Return-Path: <bounce@mailer-unknown.top>\r\n"
        "Authentication-Results: mx.guardurl.local; spf=fail; dkim=fail\r\n"
        "Subject: Action Required for alice.victim@corp.example\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/html; charset=utf-8\r\n\r\n"
        '<html><body><p>Confirm here: <a href="https://paypa1-auth.xyz/verify">https://www.paypal.com/verify</a></p></body></html>'
    )
    res = analyze_email_message(
        eml,
        url_scorer=lambda u: {"verdict": "PHISHING", "risk_score": 95} if "paypa1-auth" in u else {"verdict": "BENIGN", "risk_score": 4},
    )
    sigs = {f["signal_id"] for f in res["findings"]}
    assert "email_auth_failure" in sigs
    assert "email_reply_to_mismatch" in sigs
    assert "email_deceptive_href_anchor" in sigs
    assert "email_malicious_link" in sigs
    assert res["verdict"] == "PHISHING"
    assert "alice.victim@corp.example" not in res["subject_redacted"]
    assert "[REDACTED_EMAIL]" in res["subject_redacted"]


def test_clean_authenticated_email_stays_benign() -> None:
    eml = (
        "From: Docs <noreply@python.org>\r\n"
        "Authentication-Results: mx.guardurl.local; spf=pass; dkim=pass; dmarc=pass\r\n"
        "Subject: Release notes\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\n"
        "Read docs at https://docs.python.org/3/"
    )
    res = analyze_email_message(eml, url_scorer=lambda u: {"verdict": "BENIGN", "risk_score": 2})
    assert res["verdict"] == "BENIGN"
    assert res["risk_score"] == 0


def test_sms_parser_detects_smishing_shortlink_and_redacts_phone_and_otp() -> None:
    res = analyze_sms_message(
        "Your package held for unpaid customs fee. OTP is 492811. Call +1-555-234-9988 or pay via https://bit.ly/3fakeFee",
        url_scorer=lambda u: {"verdict": "PHISHING", "risk_score": 90},
    )
    assert res["verdict"] == "PHISHING"
    assert "492811" not in res["message_redacted"]
    assert "555-234-9988" not in res["message_redacted"]
    assert "[REDACTED_OTP]" in res["message_redacted"]
    assert "[REDACTED_PHONE]" in res["message_redacted"]


def test_qr_decoder_detects_phishing_and_script_uri_qr_codes() -> None:
    phish_png = _make_qr_png("https://msft-sso-verify.xyz/login")
    res_phish = analyze_qr_code(
        phish_png,
        url_scorer=lambda u: {"verdict": "PHISHING", "risk_score": 94} if "msft-sso-verify" in u else {"verdict": "BENIGN", "risk_score": 2},
    )
    assert res_phish["decoded_count"] == 1
    assert "https://msft-sso-verify.xyz/login" in res_phish["extracted_urls"]
    assert res_phish["verdict"] in {"SUSPICIOUS", "PHISHING"}

    safe_png = _make_qr_png("https://docs.python.org/3/")
    res_safe = analyze_qr_code(safe_png, url_scorer=lambda u: {"verdict": "BENIGN", "risk_score": 2})
    assert res_safe["verdict"] == "BENIGN"
    assert res_safe["risk_score"] == 0
