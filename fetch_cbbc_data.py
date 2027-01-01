#!/usr/bin/env python3
"""
Multi-source HKEX HSI CBBC (牛熊證街貨分佈) automated fetcher for BuyPoint Pro v2.

Fetches ALL 4 sources independently every run (never short-circuits), storing
per-source data in cbbc_data.json and per-source raw debug logs in debug_cbbc/<source>/:
  1. citic — 中信證券 (citicswarrants.com)
  2. ubs   — 瑞銀 / 瑞信舊工具 (warrants.ubs.com)
  3. jpm   — 摩通 (jpmhkwarrants.com)
  4. boci  — 中銀國際 (bocifp.com)

Strict Data-Hygiene Rules:
  - Never fabricate or invent numbers.
  - Never mix buckets or ratios across different issuers.
  - Save raw HTTP responses & diagnostics under debug_cbbc/<source_id>/.
  - If a source fails, retain that source's previous real data (fetchStatus = "failed_retained").
  - Never overwrite real data with demo data.
"""

from __future__ import annotations

import datetime
import json
import re
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HKT = datetime.timezone(datetime.timedelta(hours=8))
OUT_FILE = Path("cbbc_data.json")
DEBUG_DIR = Path("debug_cbbc")
MAX_DEBUG_BYTES = 200_000
PRIORITY_ORDER = ["citic", "ubs", "jpm", "boci"]

SOURCE_META: Dict[str, Dict[str, Any]] = {
    "citic": {
        "id": "citic",
        "name": "中信證券",
        "source": "中信證券 (citicswarrants.com)",
        "methodology": {
            "ratioMethod": "按全市場牛熊證街貨對沖期指張數佔比計算",
            "zoneInterval": "100 點收回價區間（依發行商分桶）",
            "unitLabel": "對沖期指張數（張）",
            "updateSchedule": "港股盤後更新（以頁面標示時間為準）",
        },
    },
    "ubs": {
        "id": "ubs",
        "name": "瑞銀（瑞信舊工具）",
        "source": "瑞銀 / 瑞信舊工具 (warrants.ubs.com)",
        "methodology": {
            "ratioMethod": "按全市場牛熊證街貨相對期指張數比例計算",
            "zoneInterval": "100 點收回價區間（依瑞銀街貨圖分桶）",
            "unitLabel": "相對期指張數（張）",
            "updateSchedule": "港股盤後更新（以網站標示時間為準）",
        },
    },
    "jpm": {
        "id": "jpm",
        "name": "摩通",
        "source": "摩通 (jpmhkwarrants.com)",
        "methodology": {
            "ratioMethod": "按全市場牛熊證街貨比例統計",
            "zoneInterval": "100 點收回價區間",
            "unitLabel": "對沖期指張數（張）",
            "updateSchedule": "港股盤後更新（以摩通頁面為準）",
        },
    },
    "boci": {
        "id": "boci",
        "name": "中銀國際",
        "source": "中銀國際 (bocifp.com)",
        "methodology": {
            "ratioMethod": "按全市場牛熊證街貨相對期指張數比例計算（由財經智珠網提供）",
            "zoneInterval": "100 點收回價區間（預設，頁面另支援 50–500 點）",
            "unitLabel": "街貨相對期指對沖張數（張）［括號內為一日變化］",
            "updateSchedule": "每日更新兩次：晚上 22:00（反映當日）及早上 08:00（反映上日）",
        },
    },
}

HEADERS_BASE = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
    "Accept-Language": "zh-HK,zh-TW;q=0.9,zh;q=0.8,en-US;q=0.7,en;q=0.6",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
}


def now_hkt_str() -> str:
    return datetime.datetime.now(HKT).strftime("%Y-%m-%d %H:%M HKT")


def today_hkt_date() -> str:
    return datetime.datetime.now(HKT).strftime("%Y-%m-%d")


def http_get(url: str, extra_headers: Optional[Dict[str, str]] = None, timeout: int = 18) -> Tuple[int, Dict[str, str], str, Optional[str]]:
    headers = dict(HEADERS_BASE)
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers, method="GET")
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw_bytes = resp.read()
            charset = resp.headers.get_content_charset() or "utf-8"
            text = raw_bytes.decode(charset, errors="replace")
            return status, resp_headers, text, None
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        resp_headers = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        return e.code, resp_headers, body, f"HTTP {e.code}: {e.reason}"
    except Exception as e:
        return 0, {}, "", f"{type(e).__name__}: {e}"


def detect_anti_bot(status: int, headers: Dict[str, str], body: str) -> Optional[str]:
    low = (body or "")[:6000].lower()
    if status in (403, 429, 503):
        if "cloudflare" in low or "cf-ray" in headers:
            return f"Blocked by Cloudflare (HTTP {status})"
        if "akamai" in low or "access denied" in low or "reference #" in low:
            return f"Blocked by Akamai/WAF (HTTP {status})"
        if "incapsula" in low or "imperva" in low:
            return f"Blocked by Imperva/Incapsula WAF (HTTP {status})"
        return f"HTTP {status} Access Denied / Rate Limited"
    if "just a moment..." in low and "cloudflare" in low:
        return "Cloudflare JS Challenge"
    if "captcha" in low and len(body) < 15000:
        return "CAPTCHA Challenge"
    return None


def save_debug(source_id: str, filename: str, url: str, status: int, headers: Dict[str, str], body: str, note: str) -> str:
    sub_dir = DEBUG_DIR / source_id
    sub_dir.mkdir(parents=True, exist_ok=True)
    path = sub_dir / filename
    snippet = body[:MAX_DEBUG_BYTES]
    meta_header = (
        f"SOURCE: {source_id}\n"
        f"URL: {url}\n"
        f"STATUS: {status}\n"
        f"NOTE: {note}\n"
        f"CONTENT-TYPE: {headers.get('content-type', '')}\n"
        f"SERVER: {headers.get('server', '')}\n"
        f"BODY-LEN: {len(body)}\n"
        f"{'=' * 72}\n"
    )
    path.write_text(meta_header + snippet, encoding="utf-8", errors="replace")
    return f"debug_cbbc/{source_id}/{filename}"


def extract_date_from_text(text: str) -> Optional[str]:
    m = re.search(r"(202\d)[-/.](\d{1,2})[-/.](\d{1,2})", text)
    if m:
        return f"{m.group(1)}-{int(m.group(2)):02d}-{int(m.group(3)):02d}"
    m2 = re.search(r"(\d{1,2})/(\d{1,2})/(202\d)", text)
    if m2:
        return f"{m2.group(3)}-{int(m2.group(2)):02d}-{int(m2.group(1)):02d}"
    m3 = re.search(r"(202\d)年\s*(\d{1,2})月\s*(\d{1,2})日", text)
    if m3:
        return f"{m3.group(1)}-{int(m3.group(2)):02d}-{int(m3.group(3)):02d}"
    return None


def parse_number(val: Any) -> Optional[float]:
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).replace(",", "").replace("張", "").replace("%", "").strip()
    m = re.search(r"[-+]?\d+(?:\.\d+)?", s)
    return float(m.group(0)) if m else None


def normalize_buckets(raw_buckets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    cleaned: List[Dict[str, Any]] = []
    seen_zones = set()
    for b in raw_buckets:
        zone = str(b.get("zone") or "").strip()
        mid = parse_number(b.get("mid"))
        if not zone and mid is not None:
            lo = int(mid - 50)
            hi = int(mid + 49)
            zone = f"{lo:,}-{hi:,}"
        if mid is None and zone:
            nums = [int(x.replace(",", "")) for x in re.findall(r"\d{2},?\d{3}", zone)]
            if len(nums) >= 2:
                mid = round((nums[0] + nums[1]) / 2)
            elif len(nums) == 1:
                mid = nums[0]
        bear = int(round(parse_number(b.get("bear")) or 0))
        bull = int(round(parse_number(b.get("bull")) or 0))
        if mid is None or (bear <= 0 and bull <= 0):
            continue
        zkey = f"{int(round(mid))}_{bear > 0}_{bull > 0}"
        if zkey in seen_zones:
            continue
        seen_zones.add(zkey)
        item: Dict[str, Any] = {
            "zone": zone,
            "mid": int(round(mid)),
            "bear": max(0, bear),
            "bull": max(0, bull),
        }
        if b.get("bearChange") is not None:
            bc = parse_number(b.get("bearChange"))
            if bc is not None:
                item["bearChange"] = int(round(bc))
        if b.get("bullChange") is not None:
            uc = parse_number(b.get("bullChange"))
            if uc is not None:
                item["bullChange"] = int(round(uc))
        cleaned.append(item)
    cleaned.sort(key=lambda x: x["mid"], reverse=True)
    return cleaned


def parse_boci_html(html_text: str) -> Optional[Dict[str, Any]]:
    """Dedicated parser for BOCI (bocifp.com/tc/cbbc/cbbc-hsi-os) with HTML class audit for Bull/Bear ratio order."""
    plain = re.sub(r"<[^>]+>", " ", html_text)
    plain = re.sub(r"\s+", " ", plain)

    as_of = None
    m_upd = re.search(r"最後更新時間[:：]\s*(\d{1,2}/\d{1,2}/202\d|202\d[-/]\d{1,2}[-/]\d{1,2})", plain)
    if m_upd:
        as_of = extract_date_from_text(m_upd.group(1))
    if not as_of:
        m_hist = re.search(r"以往記錄\s*(202\d-\d{2}-\d{2})", plain)
        if m_hist:
            as_of = m_hist.group(1)

    spot = None
    m_spot = re.search(r"上日收市價[:：]\s*([\d,]+(?:\.\d+)?)", plain)
    if m_spot:
        spot = parse_number(m_spot.group(1))

    # Audit raw HTML around 牛熊證比例 to determine whether 1st % is Bull or Bear!
    bull_ratio = None
    bear_ratio = None
    ratio_order_verified = False
    ratio_audit_note = "未於 HTML 屬性找到明確牛/熊標籤"

    m_raw_block = re.search(r"牛熊證比例[\s\S]{0,1200}", html_text)
    raw_snippet = m_raw_block.group(0) if m_raw_block else ""
    if raw_snippet:
        sub_dir = DEBUG_DIR / "boci"
        sub_dir.mkdir(parents=True, exist_ok=True)
        (sub_dir / "ratio_audit.txt").write_text(raw_snippet, encoding="utf-8", errors="replace")

        # Find tags immediately preceding the two percentages
        pct_matches = list(re.finditer(r"(<[^>]{0,220}>\s*)(\d{1,2}(?:\.\d+)?)%", raw_snippet))
        if len(pct_matches) >= 2:
            tag1 = pct_matches[0].group(1).lower()
            v1 = round(float(pct_matches[0].group(2)), 1)
            tag2 = pct_matches[1].group(1).lower()
            v2 = round(float(pct_matches[1].group(2)), 1)
            if abs((v1 + v2) - 100.0) <= 1.5:
                is_t1_bear = any(k in tag1 for k in ("bear", "short", "put", "熊", "red", "down"))
                is_t1_bull = any(k in tag1 for k in ("bull", "long", "call", "牛", "green", "up"))
                is_t2_bear = any(k in tag2 for k in ("bear", "short", "put", "熊", "red", "down"))
                is_t2_bull = any(k in tag2 for k in ("bull", "long", "call", "牛", "green", "up"))
                if (is_t1_bear and not is_t1_bull) or (is_t2_bull and not is_t2_bear):
                    bear_ratio, bull_ratio = v1, v2
                    ratio_order_verified = True
                    ratio_audit_note = f"HTML class 驗證：首項為熊 {v1}%、次項為牛 {v2}%"
                elif (is_t1_bull and not is_t1_bear) or (is_t2_bear and not is_t2_bull):
                    bull_ratio, bear_ratio = v1, v2
                    ratio_order_verified = True
                    ratio_audit_note = f"HTML class 驗證：首項為牛 {v1}%、次項為熊 {v2}%"
                else:
                    bull_ratio, bear_ratio = v1, v2
                    ratio_order_verified = False
                    ratio_audit_note = f"HTML 無明確牛/熊 class（暫讀首項 {v1}% / 次項 {v2}%，需與可見區間及他行對照）"

    if bull_ratio is None or bear_ratio is None:
        m_ratio = re.search(r"牛熊證比例\s*(\d{1,2}(?:\.\d+)?)%\s*(\d{1,2}(?:\.\d+)?)%", plain)
        if m_ratio:
            r1, r2 = float(m_ratio.group(1)), float(m_ratio.group(2))
            if abs((r1 + r2) - 100.0) <= 1.5:
                bull_ratio, bear_ratio = round(r1, 1), round(r2, 1)
                ratio_order_verified = False
                ratio_audit_note = f"純文字提取（未核實牛/熊左右次序：首項 {bull_ratio}% / 次項 {bear_ratio}%）"

    buckets: List[Dict[str, Any]] = []
    row_re = re.compile(
        r"(\d{2},\d{3})\s*-\s*(\d{2},\d{3})\s*收回價[:：]\s*[\d,]+至[\d,]+\s*"
        r"街貨量\(百萬份\)[:：]\s*[\d,.]+\s*街貨相對期指張數\(張\)[:：]\s*([\d,.]+)\s*"
        r"([\d,]+)\(([+-]?\d+)\)"
    )
    for m in row_re.finditer(plain):
        lo = int(m.group(1).replace(",", ""))
        hi = int(m.group(2).replace(",", ""))
        contracts = int(round(float(m.group(3).replace(",", ""))))
        chg = int(m.group(5))
        mid = round((lo + hi) / 2)
        ref = spot or 23000
        if mid >= ref:
            buckets.append({"zone": f"{lo:,}-{hi:,}", "mid": mid, "bear": contracts, "bull": 0, "bearChange": chg})
        else:
            buckets.append({"zone": f"{lo:,}-{hi:,}", "mid": mid, "bear": 0, "bull": contracts, "bullChange": chg})

    norm = normalize_buckets(buckets)
    if len(norm) >= 4:
        tb = sum(x["bull"] for x in norm)
        tr = sum(x["bear"] for x in norm)
        vis_bull_pct = round(tb / (tb + tr) * 100, 1) if (tb + tr) > 0 else None
        vis_bear_pct = round(100.0 - vis_bull_pct, 1) if vis_bull_pct is not None else None
        if bull_ratio is None or bear_ratio is None:
            bull_ratio, bear_ratio = vis_bull_pct, vis_bear_pct
            ratio_audit_note = "頁面無總比例，改由可見區間對沖張數加總計算"
        return {
            "asOfDate": as_of,
            "spotHsi": spot,
            "bullRatioPct": bull_ratio,
            "bearRatioPct": bear_ratio,
            "visibleZonesBullPct": vis_bull_pct,
            "visibleZonesBearPct": vis_bear_pct,
            "ratioOrderVerified": ratio_order_verified,
            "ratioAuditNote": ratio_audit_note,
            "buckets": norm,
        }
    return None


def parse_json_cbbc_payload(data: Any) -> Optional[Dict[str, Any]]:
    """Generic parser for issuer JSON responses containing CBBC distribution buckets."""
    buckets: List[Dict[str, Any]] = []
    bull_ratio = None
    bear_ratio = None
    spot = None
    as_of = None

    def walk(obj: Any) -> None:
        nonlocal bull_ratio, bear_ratio, spot, as_of
        if isinstance(obj, dict):
            for k, v in obj.items():
                lk = k.lower()
                if as_of is None and any(t in lk for t in ("date", "asof", "update", "trade")):
                    if isinstance(v, str):
                        d = extract_date_from_text(v)
                        if d:
                            as_of = d
                if spot is None and any(t in lk for t in ("spot", "underlyingprice", "lastprice", "hsiprice", "close")):
                    num = parse_number(v)
                    if num and 10000 <= num <= 45000:
                        spot = round(num, 2)
                if bull_ratio is None and "bull" in lk and ("ratio" in lk or "pct" in lk or "percent" in lk):
                    num = parse_number(v)
                    if num is not None and 0 < num < 100:
                        bull_ratio = round(num, 1)
                if bear_ratio is None and "bear" in lk and ("ratio" in lk or "pct" in lk or "percent" in lk):
                    num = parse_number(v)
                    if num is not None and 0 < num < 100:
                        bear_ratio = round(num, 1)
                if isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(obj, list):
            cand: List[Dict[str, Any]] = []
            for row in obj:
                if not isinstance(row, dict):
                    continue
                keys = {k.lower(): k for k in row.keys()}
                zone_val = None
                for zk in ("range", "zone", "level", "calllevel", "knockout", "strike", "label", "price_range", "name"):
                    for kl, orig in keys.items():
                        if zk in kl and row.get(orig) is not None:
                            zone_val = str(row[orig])
                            break
                    if zone_val:
                        break
                if not zone_val or not re.search(r"\d{2},?\d{3}", zone_val):
                    continue
                bull_v = None
                bear_v = None
                bull_chg = None
                bear_chg = None
                for kl, orig in keys.items():
                    val = parse_number(row.get(orig))
                    if val is None:
                        continue
                    if "bull" in kl:
                        if "chg" in kl or "change" in kl or "diff" in kl:
                            bull_chg = val
                        elif bull_v is None:
                            bull_v = val
                    elif "bear" in kl:
                        if "chg" in kl or "change" in kl or "diff" in kl:
                            bear_chg = val
                        elif bear_v is None:
                            bear_v = val
                if (bull_v is not None and bull_v > 0) or (bear_v is not None and bear_v > 0):
                    cand.append({
                        "zone": zone_val,
                        "bull": bull_v or 0,
                        "bear": bear_v or 0,
                        "bullChange": bull_chg,
                        "bearChange": bear_chg,
                    })
            if len(cand) >= 4:
                buckets.extend(cand)
            else:
                for item in obj:
                    if isinstance(item, (dict, list)):
                        walk(item)

    walk(data)
    norm = normalize_buckets(buckets)
    if norm:
        tot_bull = sum(b["bull"] for b in norm)
        tot_bear = sum(b["bear"] for b in norm)
        if (bull_ratio is None or bear_ratio is None) and (tot_bull + tot_bear) > 0:
            bull_ratio = round(tot_bull / (tot_bull + tot_bear) * 100, 1)
            bear_ratio = round(100.0 - bull_ratio, 1)
    if bull_ratio is not None and bear_ratio is None:
        bear_ratio = round(100.0 - bull_ratio, 1)
    if bear_ratio is not None and bull_ratio is None:
        bull_ratio = round(100.0 - bear_ratio, 1)

    if len(norm) >= 4 or (bull_ratio is not None and bear_ratio is not None and abs((bull_ratio + bear_ratio) - 100.0) <= 1.5):
        return {
            "asOfDate": as_of,
            "spotHsi": spot,
            "bullRatioPct": bull_ratio,
            "bearRatioPct": bear_ratio,
            "buckets": norm,
        }
    return None


def parse_html_cbbc_generic(html_text: str) -> Optional[Dict[str, Any]]:
    """Fallback HTML text/embedded-JSON extractor for CBBC ratio and knockout zone rows."""
    for m in re.finditer(r"(\{[\s\S]{80,250000}?\}|\[[\s\S]{80,250000}?\])", html_text):
        chunk = m.group(1)
        if not any(kw in chunk.lower() for kw in ("bull", "bear", "22,000", "23,000", "24,000", "21,000", "25,000")):
            continue
        try:
            obj = json.loads(chunk)
            parsed = parse_json_cbbc_payload(obj)
            if parsed and len(parsed.get("buckets", [])) >= 4:
                return parsed
        except Exception:
            continue

    plain = re.sub(r"<[^>]+>", " ", html_text)
    plain = re.sub(r"\s+", " ", plain)
    as_of = extract_date_from_text(plain)

    bull_ratio = None
    bear_ratio = None
    m_ratio = re.search(r"牛熊(?:證)?(?:街貨)?比例[^\d]{0,12}(\d{1,2}(?:\.\d+)?)\s*[:：/]\s*(\d{1,2}(?:\.\d+)?)", plain)
    if m_ratio:
        b1, b2 = float(m_ratio.group(1)), float(m_ratio.group(2))
        if abs((b1 + b2) - 100.0) <= 1.5:
            bull_ratio, bear_ratio = round(b1, 1), round(b2, 1)

    buckets: List[Dict[str, Any]] = []
    spot = None
    m_spot = re.search(r"(?:恒生指數|恒指|現價|收報|上日收市價)[^\d]{0,10}(\d{2},\d{3}(?:\.\d+)?)", plain)
    if m_spot:
        spot = parse_number(m_spot.group(1))

    for zm in re.finditer(r"(\d{2},\d{3})\s*[-–至~]\s*(\d{2},\d{3})\s*([^\d]{0,20})([\d,]+)", plain):
        lo = int(zm.group(1).replace(",", ""))
        hi = int(zm.group(2).replace(",", ""))
        val = int(zm.group(4).replace(",", ""))
        if not (12000 <= lo <= 38000 and 10 <= (hi - lo) <= 500 and val > 0):
            continue
        mid = round((lo + hi) / 2)
        ref = spot or 23000
        if mid >= ref:
            buckets.append({"zone": f"{lo:,}-{hi:,}", "mid": mid, "bear": val, "bull": 0})
        else:
            buckets.append({"zone": f"{lo:,}-{hi:,}", "mid": mid, "bear": 0, "bull": val})

    norm = normalize_buckets(buckets)
    if len(norm) >= 4 or (bull_ratio is not None and bear_ratio is not None):
        if (bull_ratio is None or bear_ratio is None) and norm:
            tb = sum(x["bull"] for x in norm)
            tr = sum(x["bear"] for x in norm)
            if (tb + tr) > 0:
                bull_ratio = round(tb / (tb + tr) * 100, 1)
                bear_ratio = round(100.0 - bull_ratio, 1)
        return {
            "asOfDate": as_of,
            "spotHsi": spot,
            "bullRatioPct": bull_ratio,
            "bearRatioPct": bear_ratio,
            "buckets": norm,
        }
    return None


def fetch_source_generic(
    source_id: str,
    candidates: List[Tuple[str, str]],
    extra_headers: Dict[str, str],
    custom_parser=None,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    logs: List[Dict[str, Any]] = []
    for idx, (tag, url) in enumerate(candidates, 1):
        status, headers, body, err = http_get(url, extra_headers)
        anti = detect_anti_bot(status, headers, body)
        note = anti or err or "OK"
        dbg_file = save_debug(source_id, f"{idx:02d}_{tag}.txt", url, status, headers, body, note)
        logs.append({
            "tag": tag,
            "url": url,
            "status": status,
            "note": note,
            "debugFile": dbg_file,
            "bodyLen": len(body),
        })

        if status == 200 and not anti and body:
            parsed = None
            if custom_parser is not None:
                parsed = custom_parser(body)
            if not parsed:
                ct = headers.get("content-type", "").lower()
                if "json" in ct or body.lstrip().startswith(("{", "[")):
                    try:
                        parsed = parse_json_cbbc_payload(json.loads(body))
                    except Exception:
                        parsed = None
            if not parsed:
                parsed = parse_html_cbbc_generic(body)
            if parsed and len(parsed.get("buckets", [])) >= 4:
                parsed["sourceUrl"] = url
                return parsed, logs
    return None, logs


def fetch_citic() -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    return fetch_source_generic(
        "citic",
        [
            ("citic_dist_api", "https://www.citicswarrants.com/api/cbbc/distribution?underlying=HSI&lang=tc"),
            ("citic_dist_page", "https://www.citicswarrants.com/tc/market-data/cbbc-distribution"),
            ("citic_cbbc_chart", "https://www.citicswarrants.com/tc/cbbc/cbbc-distribution"),
            ("citic_quick_search", "https://www.citicswarrants.com/tc/cbbc/quick-search"),
            ("citic_focus", "https://www.citicswarrants.com/tc/education/citics-focus"),
        ],
        {"Referer": "https://www.citicswarrants.com/tc/"},
    )


def fetch_ubs() -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    return fetch_source_generic(
        "ubs",
        [
            ("ubs_cbbc_json", "https://warrants.ubs.com/tc/cbbc/outstanding-chart-data?ucode=HSI"),
            ("ubs_cbbc_api", "https://warrants.ubs.com/api/cbbc/outstanding?ucode=HSI&lang=tc"),
            ("ubs_cbbc_page", "https://warrants.ubs.com/tc/cbbc/outstanding-chart"),
            ("ubs_cbbc_dist", "https://warrants.ubs.com/tc/market-statistics/cbbc-outstanding"),
        ],
        {
            "Referer": "https://warrants.ubs.com/tc/cbbc/outstanding-chart",
            "Cookie": "disclaimer=accepted; hk_disclaimer=1; lang=tc",
        },
    )


def fetch_jpm() -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    return fetch_source_generic(
        "jpm",
        [
            ("jpm_cbbc_api", "https://www.jpmhkwarrants.com/zh_hk/cbbc/cbbc-distribution-data?ucode=HSI"),
            ("jpm_cbbc_page", "https://www.jpmhkwarrants.com/zh_hk/cbbc/cbbc-distribution"),
            ("jpm_home", "https://www.jpmhkwarrants.com/zh_hk/home"),
        ],
        {
            "Referer": "https://www.jpmhkwarrants.com/zh_hk/cbbc/cbbc-distribution",
            "Accept": "application/json, text/html;q=0.9,*/*;q=0.8",
        },
    )


def fetch_boci() -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    return fetch_source_generic(
        "boci",
        [
            ("boci_hsi_os", "https://www.bocifp.com/tc/cbbc/cbbc-hsi-os"),
            ("boci_hsi_os_100", "https://www.bocifp.com/tc/cbbc/cbbc-hsi-os?interval=100"),
        ],
        {"Referer": "https://www.bocifp.com/tc/"},
        custom_parser=parse_boci_html,
    )


FETCHERS = {
    "citic": fetch_citic,
    "ubs": fetch_ubs,
    "jpm": fetch_jpm,
    "boci": fetch_boci,
}


def load_previous_sources() -> Dict[str, Dict[str, Any]]:
    if not OUT_FILE.exists():
        return {}
    try:
        prev = json.loads(OUT_FILE.read_text(encoding="utf-8"))
        if isinstance(prev, dict) and isinstance(prev.get("sources"), dict):
            return prev["sources"]
    except Exception:
        return {}
    return {}


def main() -> None:
    DEBUG_DIR.mkdir(parents=True, exist_ok=True)
    attempt_time = now_hkt_str()
    prev_sources = load_previous_sources()
    sources_out: Dict[str, Dict[str, Any]] = {}
    succeeded: List[str] = []
    failed: List[str] = []

    # Fetch EVERY source independently (never short-circuit!)
    for sid in PRIORITY_ORDER:
        meta = SOURCE_META[sid]
        result, logs = FETCHERS[sid]()
        if result is not None:
            as_of = result.get("asOfDate") or today_hkt_date()
            sources_out[sid] = {
                "id": sid,
                "name": meta["name"],
                "source": meta["source"],
                "sourceUrl": result["sourceUrl"],
                "fetchStatus": "ok",
                "isRealData": True,
                "asOfDate": as_of,
                "fetchedAtHkt": attempt_time,
                "lastAttemptAtHkt": attempt_time,
                "spotHsi": result.get("spotHsi"),
                "bullRatioPct": result.get("bullRatioPct"),
                "bearRatioPct": result.get("bearRatioPct"),
                "visibleZonesBullPct": result.get("visibleZonesBullPct"),
                "visibleZonesBearPct": result.get("visibleZonesBearPct"),
                "ratioOrderVerified": result.get("ratioOrderVerified", True),
                "ratioAuditNote": result.get("ratioAuditNote"),
                "buckets": result.get("buckets", []),
                "methodology": meta["methodology"],
                "errorMessage": None,
                "attempts": logs,
            }
            succeeded.append(sid)
            print(f"[OK] {sid} ({meta['name']}): asOf={as_of}, buckets={len(result.get('buckets', []))}")
        else:
            failed.append(sid)
            prev_item = prev_sources.get(sid)
            last_note = logs[-1]["note"] if logs else "Unknown error"
            if isinstance(prev_item, dict) and prev_item.get("isRealData") is True and prev_item.get("asOfDate"):
                retained = dict(prev_item)
                retained["fetchStatus"] = "failed_retained"
                retained["lastAttemptAtHkt"] = attempt_time
                retained["methodology"] = meta["methodology"]
                retained["errorMessage"] = f"{meta['name']} 自動抓取失敗（{last_note}），保留上一份真實數據（{prev_item['asOfDate']}）"
                retained["attempts"] = logs
                sources_out[sid] = retained
                print(f"[RETAINED] {sid} ({meta['name']}): failed ({last_note}), retained {prev_item['asOfDate']}")
            else:
                sources_out[sid] = {
                    "id": sid,
                    "name": meta["name"],
                    "source": meta["source"],
                    "sourceUrl": logs[0]["url"] if logs else None,
                    "fetchStatus": "failed_no_real_data",
                    "isRealData": False,
                    "asOfDate": None,
                    "fetchedAtHkt": None,
                    "lastAttemptAtHkt": attempt_time,
                    "spotHsi": None,
                    "bullRatioPct": None,
                    "bearRatioPct": None,
                    "buckets": [],
                    "methodology": meta["methodology"],
                    "errorMessage": f"{meta['name']} 自動抓取失敗（{last_note}），尚無歷史真實數據",
                    "attempts": logs,
                }
                print(f"[FAIL] {sid} ({meta['name']}): {last_note}")

    # Pick top-level default winner strictly for backward compatibility
    default_id = next((s for s in PRIORITY_ORDER if sources_out[s]["fetchStatus"] == "ok"), None)
    if default_id is None:
        default_id = next((s for s in PRIORITY_ORDER if sources_out[s]["isRealData"]), None)

    # Cross-source direction consistency audit (detect opposite Bull/Bear bias across issuers)
    valid_ratios = []
    for sid in PRIORITY_ORDER:
        it = sources_out[sid]
        if it.get("isRealData") and it.get("bullRatioPct") is not None and it.get("bearRatioPct") is not None:
            valid_ratios.append({
                "id": sid,
                "name": it["name"],
                "asOfDate": it.get("asOfDate"),
                "bullRatioPct": float(it["bullRatioPct"]),
                "bearRatioPct": float(it["bearRatioPct"]),
                "direction": "BULL_HEAVY" if float(it["bullRatioPct"]) > 50 else ("BEAR_HEAVY" if float(it["bullRatioPct"]) < 50 else "BALANCED"),
                "ratioOrderVerified": it.get("ratioOrderVerified", True),
            })
    dirs = {x["direction"] for x in valid_ratios if x["direction"] != "BALANCED"}
    max_spread = (max(x["bullRatioPct"] for x in valid_ratios) - min(x["bullRatioPct"] for x in valid_ratios)) if len(valid_ratios) >= 2 else 0.0
    has_unverified = any(not x["ratioOrderVerified"] for x in valid_ratios)
    direction_conflict = (len(dirs) > 1) or (max_spread >= 10.0)

    cross_audit = {
        "hasConflict": direction_conflict,
        "hasUnverifiedOrder": has_unverified,
        "maxBullRatioSpreadPct": round(max_spread, 1),
        "comparedSources": valid_ratios,
        "warningText": (
            "來源間方向不一致，慎用（不同券商牛熊比方向相反或差距 ≥10%，請核對原始頁面與口徑）"
            if direction_conflict else (
                "部分來源牛熊比左右次序未由 HTML class 核實，請對照可見區間與他行比例慎用"
                if has_unverified else None
            )
        ),
    }

    top_payload: Dict[str, Any] = {
        "schemaVersion": 2,
        "defaultPriority": PRIORITY_ORDER,
        "lastAttemptAtHkt": attempt_time,
        "succeededSources": succeeded,
        "failedSources": failed,
        "defaultSourceId": default_id,
        "crossSourceAudit": cross_audit,
        "sources": sources_out,
    }

    (DEBUG_DIR / "fetch_log.json").write_text(
        json.dumps(
            {
                "attemptedAtHkt": attempt_time,
                "succeededSources": succeeded,
                "failedSources": failed,
                "sources": {
                    sid: {
                        "name": sources_out[sid]["name"],
                        "fetchStatus": sources_out[sid]["fetchStatus"],
                        "asOfDate": sources_out[sid]["asOfDate"],
                        "bucketCount": len(sources_out[sid]["buckets"]),
                        "errorMessage": sources_out[sid]["errorMessage"],
                        "attempts": sources_out[sid]["attempts"],
                    }
                    for sid in PRIORITY_ORDER
                },
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    OUT_FILE.write_text(json.dumps(top_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[DONE] Succeeded={succeeded}, Failed={failed} -> wrote {OUT_FILE}")


if __name__ == "__main__":
    main()
