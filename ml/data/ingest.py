"""Phase 2 URL dataset ingestion from OpenPhish, URLhaus, PhishTank, Tranco, and Common Crawl."""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import os
import sys
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import requests
from dotenv import load_dotenv
from guardurl_features import extract_registered_domain

from ml.data.clean import clean_with_audit

RAW_DIR = Path(__file__).resolve().parent / "raw"
PROCESSED_DIR = Path(__file__).resolve().parent / "processed"
DATA_SOURCES_MD = Path(__file__).resolve().parent / "DATA_SOURCES.md"

OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_EXPORT_TEMPLATE = "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/recent.csv"
PHISHTANK_PUBLIC_URL = "https://data.phishtank.com/data/online-valid.csv.gz"
PHISHTANK_KEY_URL_TEMPLATE = "https://data.phishtank.com/data/{api_key}/online-valid.csv.gz"
TRANCO_LATEST_API = "https://tranco-list.eu/api/lists/date/latest"
COMMONCRAWL_COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"


class FeedUnavailableError(RuntimeError):
    """Raised when a required threat-intel or benign feed cannot be fetched without auth/manual input."""


def _is_placeholder(val: str | None) -> bool:
    return not val or val.strip() == "" or val.strip().startswith("replace-with-")


def _scrub_secret(text: str, secret: str | None) -> str:
    if not secret:
        return text
    token = secret.strip()
    return text.replace(token, "<REDACTED>") if token else text


def _fetch_openphish(raw_dir: Path, *, refresh: bool) -> tuple[list[dict[str, Any]], str]:
    target = raw_dir / "openphish_feed.txt"
    if refresh or not target.exists():
        resp = requests.get(
            OPENPHISH_URL,
            headers={"User-Agent": "guardurl-research/1.0"},
            timeout=30,
        )
        resp.raise_for_status()
        target.write_text(resp.text, encoding="utf-8")
    lines = [ln.strip() for ln in target.read_text(encoding="utf-8").splitlines() if ln.strip()]
    records = [
        {"url": u, "label": 1, "source": "openphish", "first_seen": None} for u in lines
    ]
    return records, OPENPHISH_URL


def _fetch_urlhaus(raw_dir: Path, *, refresh: bool) -> tuple[list[dict[str, Any]], str]:
    manual_csv = raw_dir / "urlhaus_recent.csv"
    manual_zip = raw_dir / "urlhaus_recent.zip"
    auth_key = os.getenv("URLHAUS_AUTH_KEY") or os.getenv("ABUSECH_AUTH_KEY")

    if not manual_csv.exists() and not manual_zip.exists():
        if _is_placeholder(auth_key):
            raise FeedUnavailableError(
                "URLhaus (abuse.ch) now requires an Auth-Key (since 21 October 2026).\n"
                "Please do ONE of the following and re-run `python -m ml.data.ingest`:\n"
                "  1. Register for a free Auth-Key at https://auth.abuse.ch/ and add\n"
                "     URLHAUS_AUTH_KEY=<your-key> to your .env file (or PowerShell env).\n"
                "  2. Or manually download:\n"
                "     https://urlhaus-api.abuse.ch/v2/files/exports/<YOUR-AUTH-KEY>/recent.csv\n"
                f"     and save it to: {manual_csv}"
            )
        key = auth_key.strip()  # type: ignore[union-attr]
        url = URLHAUS_EXPORT_TEMPLATE.format(auth_key=key)
        try:
            resp = requests.get(
                url,
                headers={"Auth-Key": key, "User-Agent": "guardurl-research/1.0"},
                timeout=60,
            )
        except requests.RequestException as exc:
            raise FeedUnavailableError(
                f"URLhaus network error: {_scrub_secret(str(exc), key)}"
            ) from None
        if resp.status_code in {401, 403, 404, 410}:
            raise FeedUnavailableError(
                f"URLhaus export failed with HTTP {resp.status_code}.\n"
                "Verify your free Auth-Key at https://auth.abuse.ch/ and set URLHAUS_AUTH_KEY,\n"
                f"or manually place the CSV export at {manual_csv}."
            )
        if resp.status_code >= 400:
            raise FeedUnavailableError(
                f"URLhaus export failed with HTTP {resp.status_code}."
            )
        manual_csv.write_bytes(resp.content)
    elif refresh and not _is_placeholder(auth_key):
        key = auth_key.strip()  # type: ignore[union-attr]
        url = URLHAUS_EXPORT_TEMPLATE.format(auth_key=key)
        try:
            resp = requests.get(
                url,
                headers={"Auth-Key": key, "User-Agent": "guardurl-research/1.0"},
                timeout=60,
            )
        except requests.RequestException as exc:
            raise FeedUnavailableError(
                f"URLhaus network error: {_scrub_secret(str(exc), key)}"
            ) from None
        if resp.status_code >= 400:
            raise FeedUnavailableError(
                f"URLhaus export refresh failed with HTTP {resp.status_code}."
            )
        manual_csv.write_bytes(resp.content)

    text = ""
    if manual_csv.exists():
        text = manual_csv.read_text(encoding="utf-8", errors="replace")
    elif manual_zip.exists():
        with zipfile.ZipFile(manual_zip) as zf:
            csv_names = [n for n in zf.namelist() if n.endswith(".csv")]
            if not csv_names:
                raise FeedUnavailableError(f"No .csv entry found inside {manual_zip}")
            text = zf.read(csv_names[0]).decode("utf-8", errors="replace")

    records: list[dict[str, Any]] = []
    data_lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(data_lines)))
    for row in reader:
        # URLhaus csv_recent columns: id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter
        if len(row) < 3:
            continue
        if row[0].lower() == "id" and row[2].lower() == "url":
            continue
        first_seen = row[1].strip() if len(row) > 1 and row[1].strip() else None
        records.append(
            {
                "url": row[2].strip(),
                "label": 1,
                "source": "urlhaus",
                "first_seen": first_seen,
            }
        )
    return records, "https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH_KEY>/recent.csv"


def _fetch_phishtank(raw_dir: Path, *, refresh: bool) -> tuple[list[dict[str, Any]], str]:
    gz_path = raw_dir / "phishtank_online_valid.csv.gz"
    csv_path = raw_dir / "phishtank_online_valid.csv"
    api_key = os.getenv("PHISHTANK_API_KEY")
    user_agent = os.getenv("PHISHTANK_USER_AGENT", "phishtank/guardurl-research")

    endpoint = (
        PHISHTANK_KEY_URL_TEMPLATE.format(api_key=api_key.strip())
        if not _is_placeholder(api_key)
        else PHISHTANK_PUBLIC_URL
    )

    if refresh or (not gz_path.exists() and not csv_path.exists()):
        resp = requests.get(endpoint, headers={"User-Agent": user_agent}, timeout=60)
        if resp.status_code in {403, 429, 509}:
            raise FeedUnavailableError(
                f"PhishTank download blocked with HTTP {resp.status_code}.\n"
                "Set PHISHTANK_API_KEY & unique PHISHTANK_USER_AGENT in .env, OR download\n"
                f"https://data.phishtank.com/data/online-valid.csv.gz manually to {gz_path}."
            )
        resp.raise_for_status()
        gz_path.write_bytes(resp.content)

    if gz_path.exists():
        raw_bytes = gzip.decompress(gz_path.read_bytes())
        text = raw_bytes.decode("utf-8", errors="replace")
    else:
        text = csv_path.read_text(encoding="utf-8", errors="replace")

    records: list[dict[str, Any]] = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        u = (row.get("url") or "").strip()
        if not u:
            continue
        sub_time = (row.get("submission_time") or "").strip() or None
        records.append(
            {
                "url": u,
                "label": 1,
                "source": "phishtank",
                "first_seen": sub_time,
            }
        )
    return records, PHISHTANK_PUBLIC_URL


def _fetch_tranco(
    raw_dir: Path,
    *,
    limit: int,
    refresh: bool,
) -> tuple[list[dict[str, Any]], set[str], str]:
    target = raw_dir / "tranco_top1m.csv"
    source_url = TRANCO_LATEST_API
    if refresh or not target.exists():
        meta = requests.get(
            TRANCO_LATEST_API,
            headers={"User-Agent": "guardurl-research/1.0"},
            timeout=30,
        )
        meta.raise_for_status()
        dl_url = meta.json()["download"]
        source_url = dl_url
        resp = requests.get(dl_url, headers={"User-Agent": "guardurl-research/1.0"}, timeout=90)
        resp.raise_for_status()
        if dl_url.endswith(".zip") or resp.content[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                first_name = zf.namelist()[0]
                target.write_bytes(zf.read(first_name))
        else:
            target.write_bytes(resp.content)

    domains: list[str] = []
    all_tranco_domains: set[str] = set()
    with target.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        for row in reader:
            if len(row) >= 2:
                dom = row[1].strip().lower()
                all_tranco_domains.add(dom)
                if len(domains) < limit:
                    domains.append(dom)

    records = [
        {"url": f"https://{d}/", "label": 0, "source": "tranco", "first_seen": None}
        for d in domains
    ]
    return records, all_tranco_domains, source_url


def _gunzip_concat_seek(data: bytes) -> bytes:
    """Decompress all complete concatenated gzip members found in a partial Range response."""
    out: list[bytes] = []
    pos = data.find(b"\x1f\x8b\x08\x00")
    while pos != -1 and pos < len(data):
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out.append(dec.decompress(data[pos:]))
        except zlib.error:
            pos = data.find(b"\x1f\x8b\x08\x00", pos + 1)
            continue
        if not dec.eof or not dec.unused_data:
            break
        next_pos = len(data) - len(dec.unused_data)
        if data[next_pos : next_pos + 4] == b"\x1f\x8b\x08\x00":
            pos = next_pos
        else:
            pos = data.find(b"\x1f\x8b\x08\x00", next_pos)
    return b"".join(out)


def _fetch_commoncrawl_benign(
    raw_dir: Path,
    tranco_domains: set[str],
    *,
    target_count: int,
    refresh: bool,
) -> tuple[list[dict[str, Any]], str]:
    """Fetch real benign URLs with paths & queries from static Common Crawl CDX index shards."""
    target = raw_dir / "commoncrawl_benign_urls.jsonl"
    index_manifest_url = COMMONCRAWL_COLLINFO_URL

    if refresh or not target.exists():
        coll_resp = requests.get(
            COMMONCRAWL_COLLINFO_URL,
            headers={"User-Agent": "guardurl-research/1.0"},
            timeout=30,
        )
        coll_resp.raise_for_status()
        crawl_id = str(coll_resp.json()[0]["id"])
        index_manifest_url = f"https://data.commoncrawl.org/crawl-data/{crawl_id}/cc-index.paths.gz"

        paths_resp = requests.get(
            index_manifest_url,
            headers={"User-Agent": "guardurl-research/1.0"},
            timeout=30,
        )
        paths_resp.raise_for_status()
        shard_paths = [
            ln.strip()
            for ln in gzip.decompress(paths_resp.content).decode("utf-8").splitlines()
            if ln.strip().endswith(".gz") and "cdx-" in ln
        ]
        if not shard_paths:
            raise FeedUnavailableError(f"No CDX shard paths returned from {index_manifest_url}")

        # Sample evenly spaced byte ranges across all CDX shards (fast CDN reads, zero CDX API 504s)
        offsets = (0, 20_000_000, 50_000_000, 90_000_000, 140_000_000, 195_000_000)
        slice_tasks = [(sp, off) for off in offsets for sp in shard_paths]

        sess = requests.Session()
        sess.headers.update({"User-Agent": "guardurl-research/1.0"})

        def _read_slice(item: tuple[str, int]) -> list[tuple[str, str]]:
            shard_path, offset = item
            url = f"https://data.commoncrawl.org/{shard_path}"
            try:
                r = sess.get(url, headers={"Range": f"bytes={offset}-{offset + 327679}"}, timeout=15)
                if r.status_code not in (200, 206):
                    return []
                decoded = _gunzip_concat_seek(r.content).decode("utf-8", errors="replace")
            except requests.RequestException:
                return []
            out: list[tuple[str, str]] = []
            for ln in decoded.splitlines()[1:-1]:
                parts = ln.split(" ", 2)
                if len(parts) < 3:
                    continue
                try:
                    entry = json.loads(parts[2])
                except json.JSONDecodeError:
                    continue
                if str(entry.get("status") or "") != "200":
                    continue
                mime = str(entry.get("mime") or "").lower()
                if mime and "html" not in mime and "xhtml" not in mime:
                    continue
                raw_url = str(entry.get("url") or "").strip()
                if not raw_url:
                    continue
                tail = raw_url.split("://", 1)[-1].partition("/")[2]
                if not (tail.strip("/") or "?" in raw_url):
                    continue
                out.append((raw_url, str(entry.get("timestamp") or "").strip()))
            return out

        collected_lines: list[str] = []
        seen_urls: set[str] = set()
        per_domain_counts: dict[str, int] = {}

        batch_size = 64
        with ThreadPoolExecutor(max_workers=16) as pool:
            for start in range(0, len(slice_tasks), batch_size):
                if len(collected_lines) >= target_count:
                    break
                batch = slice_tasks[start : start + batch_size]
                for rows in pool.map(_read_slice, batch):
                    for raw_url, ts in rows:
                        if raw_url in seen_urls:
                            continue
                        reg_dom = extract_registered_domain(raw_url)
                        if not reg_dom or reg_dom not in tranco_domains:
                            continue
                        if per_domain_counts.get(reg_dom, 0) >= 40:
                            continue
                        seen_urls.add(raw_url)
                        per_domain_counts[reg_dom] = per_domain_counts.get(reg_dom, 0) + 1
                        iso_ts: str | None = None
                        if len(ts) == 14 and ts.isdigit():
                            iso_ts = (
                                f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}T"
                                f"{ts[8:10]}:{ts[10:12]}:{ts[12:14]}Z"
                            )
                        collected_lines.append(json.dumps({"url": raw_url, "first_seen": iso_ts}))
                        if len(collected_lines) >= target_count:
                            break
                    if len(collected_lines) >= target_count:
                        break
                print(
                    f"[ingest] Common Crawl shard slices processed={min(start + batch_size, len(slice_tasks))}, "
                    f"collected={len(collected_lines)}/{target_count}, "
                    f"unique_domains={len(per_domain_counts)}",
                    flush=True,
                )

        if not collected_lines:
            raise FeedUnavailableError(
                "Common Crawl CDX shard sampling returned zero benign path/query URLs.\n"
                "Check network connectivity to https://data.commoncrawl.org/ and re-run."
            )
        target.write_text("\n".join(collected_lines) + "\n", encoding="utf-8")

    records: list[dict[str, Any]] = []
    for line in target.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        records.append(
            {
                "url": obj["url"],
                "label": 0,
                "source": "commoncrawl_cdx",
                "first_seen": obj.get("first_seen"),
            }
        )
    return records, index_manifest_url


def _write_data_sources_md(
    stats: dict[str, dict[str, int]],
    urls: dict[str, str],
    collected_date: str,
    audit: dict[str, int],
) -> None:
    terms = {
        "openphish": ("OpenPhish Community Feed", "Free community threat feed (attribution)"),
        "urlhaus": ("abuse.ch URLhaus Recent CSV", "CC0 / abuse.ch terms (free Auth-Key)"),
        "phishtank": ("PhishTank Online Valid CSV", "PhishTank Developer Terms"),
        "tranco": ("Tranco Top Sites List", "Public research list (CC BY / research citation)"),
        "commoncrawl_cdx": (
            "Common Crawl CDX Index (benign URLs with paths/queries)",
            "Common Crawl Terms of Use",
        ),
    }
    rows_md = []
    for key, (label, license_info) in terms.items():
        s = stats.get(key, {"raw": 0, "cleaned": 0})
        rows_md.append(
            f"| {label} | `{urls.get(key, '')}` | {license_info} | {collected_date} | "
            f"{s['raw']} | {s['cleaned']} |"
        )
    total_raw = sum(v["raw"] for v in stats.values())
    total_clean = sum(v["cleaned"] for v in stats.values())
    content = (
        "# GuardURL Phase 2 Data Sources\n\n"
        "| Source | Feed / Index URL | License / Terms | Collection Date (UTC) | "
        "Raw Rows | Cleaned Rows |\n"
        "| --- | --- | --- | --- | ---: | ---: |\n"
        + "\n".join(rows_md)
        + f"\n| **Total** | — | — | {collected_date} | **{total_raw}** | **{total_clean}** |\n\n"
        "## Cleaning & Cross-Feed Filtering Summary\n\n"
        "- **Canonicalization:** Lowercase scheme/host, IDNA/punycode host normalization, fragment stripping, "
        "default port removal (`80`/`443`), drop whitespace/non-HTTP(S)/invalid hosts, drop RFC1918/loopback/test hosts.\n"
        f"- **Invalid or dead/reserved entries dropped:** `{audit.get('invalid_or_dead_dropped', 0)}`\n"
        f"- **Empty registered-domain entries dropped:** `{audit.get('empty_registered_domain_dropped', 0)}`\n"
        f"- **Cross-feed host conflicts removed:** `{audit.get('conflicting_hosts_count', 0)}` conflicting hosts "
        f"appearing in both benign sources and the three malicious feeds (`{audit.get('conflicting_rows_dropped', 0)}` rows dropped)\n"
        f"- **Exact normalized URL duplicates dropped:** `{audit.get('duplicates_dropped', 0)}`\n"
        f"- **Per-`(registered_domain, label)` burst cap (`max=200`):** `{audit.get('domain_burst_capped_dropped', 0)}` excess rows capped "
        "(preserves 100% of unique registered domains while preventing single multi-tenant hosts such as `raw.githubusercontent.com` from dominating splits).\n"
    )
    DATA_SOURCES_MD.write_text(content, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest and clean GuardURL Phase 2 URL datasets.")
    parser.add_argument("--tranco-limit", type=int, default=40000)
    parser.add_argument("--cc-limit", type=int, default=12000)
    parser.add_argument("--refresh", action="store_true", help="Re-download existing raw feeds")
    args = parser.parse_args(argv)

    load_dotenv(override=False)
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    source_urls: dict[str, str] = {}
    all_rows: list[dict[str, Any]] = []

    try:
        op_rows, source_urls["openphish"] = _fetch_openphish(RAW_DIR, refresh=args.refresh)
        all_rows.extend(op_rows)

        pt_rows, source_urls["phishtank"] = _fetch_phishtank(RAW_DIR, refresh=args.refresh)
        all_rows.extend(pt_rows)

        uh_rows, source_urls["urlhaus"] = _fetch_urlhaus(RAW_DIR, refresh=args.refresh)
        all_rows.extend(uh_rows)

        tr_rows, tranco_domains, source_urls["tranco"] = _fetch_tranco(
            RAW_DIR, limit=args.tranco_limit, refresh=args.refresh
        )
        all_rows.extend(tr_rows)

        cc_rows, source_urls["commoncrawl_cdx"] = _fetch_commoncrawl_benign(
            RAW_DIR,
            tranco_domains,
            target_count=args.cc_limit,
            refresh=args.refresh,
        )
        all_rows.extend(cc_rows)
    except (FeedUnavailableError, requests.RequestException) as exc:
        print(f"[ingest] STOPPED — data source unavailable:\n{exc}", file=sys.stderr)
        return 2

    cleaned_df, stats, audit = clean_with_audit(all_rows)
    out_parquet = PROCESSED_DIR / "urls.parquet"
    cleaned_df.to_parquet(out_parquet, index=False)
    (PROCESSED_DIR / "cleaning_audit.json").write_text(
        json.dumps({"stats": stats, "audit": audit}, indent=2) + "\n",
        encoding="utf-8",
    )

    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    _write_data_sources_md(stats, source_urls, today_utc, audit)

    print(f"[ingest] Saved {len(cleaned_df)} cleaned URLs to {out_parquet}")
    print(f"[ingest] Cleaning audit: {json.dumps(audit)}")
    for src, cnts in stats.items():
        print(f"[ingest]   {src}: raw={cnts['raw']} cleaned={cnts['cleaned']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
