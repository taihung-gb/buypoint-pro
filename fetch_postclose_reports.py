#!/usr/bin/env python3
"""
Automated Post-Close Reports Pipeline for BuyPoint Pro v2:
  1. HKEX HSI Options Daily Market Report (hsioYYMMDD.htm) -> options_data.json + debug_options/
  2. HKEX Southbound Stock Connect Daily Stats -> southbound_data.json + debug_southbound/
  3. HSI Research Terminal Walk-Forward Backtest & Factor IC (recomputed from market_data.json ^HSI EOD) -> terminal_data.json

Strict Data-Hygiene Rules:
  - Pure Python stdlib (zero third-party dependencies).
  - Never fabricate numbers. Never overwrite previous real data with demo data.
  - On fetch failure, retain previous real JSON untouched and mark fetchStatus = "failed_retained" with errorMessage.
"""

from __future__ import annotations

import calendar
import datetime
import json
import math
import re
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HKT = datetime.timezone(datetime.timedelta(hours=8))
MARKET_FILE = Path("market_data.json")
OPT_FILE = Path("options_data.json")
SB_FILE = Path("southbound_data.json")
TERM_FILE = Path("terminal_data.json")
DEBUG_OPT_DIR = Path("debug_options")
DEBUG_SB_DIR = Path("debug_southbound")
MAX_DEBUG_BYTES = 180_000

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
    "Accept-Language": "en-US,en;q=0.9,zh-HK;q=0.8",
    "Cache-Control": "no-cache",
}

MONTH_MAP = {
    "JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
    "JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}

HK_ETF_CODES = {
    "2800", "2828", "3033", "3032", "3067", "3110", "2822", "2823",
    "3188", "3088", "7200", "7226", "7500", "7552", "3037", "3115",
}


def now_hkt_str() -> str:
    return datetime.datetime.now(HKT).strftime("%Y-%m-%d %H:%M HKT")


def today_hkt() -> datetime.date:
    return datetime.datetime.now(HKT).date()


def http_get(url: str, extra_headers: Optional[Dict[str, str]] = None, timeout: int = 18) -> Tuple[int, Dict[str, str], str, Optional[str]]:
    headers = dict(HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers, method="GET")
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read()
            charset = resp.headers.get_content_charset() or "utf-8"
            return status, resp_headers, raw.decode(charset, errors="replace"), None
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


def detect_waf(status: int, headers: Dict[str, str], body: str) -> Optional[str]:
    low = (body or "")[:5000].lower()
    if status in (403, 429, 503):
        if "akamai" in low or "access denied" in low or "reference #" in low:
            return f"Blocked by Akamai/WAF (HTTP {status})"
        if "cloudflare" in low or "cf-ray" in headers:
            return f"Blocked by Cloudflare (HTTP {status})"
        return f"HTTP {status} Access Denied / Rate Limited"
    return None


def save_debug(folder: Path, filename: str, url: str, status: int, headers: Dict[str, str], body: str, note: str) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / filename
    hdr = (
        f"URL: {url}\nSTATUS: {status}\nNOTE: {note}\n"
        f"CONTENT-TYPE: {headers.get('content-type', '')}\nBODY-LEN: {len(body)}\n"
        f"{'=' * 70}\n"
    )
    p.write_text(hdr + body[:MAX_DEBUG_BYTES], encoding="utf-8", errors="replace")
    return f"{folder.name}/{filename}"


def load_hsi_bars() -> List[Dict[str, Any]]:
    if not MARKET_FILE.exists():
        return []
    try:
        data = json.loads(MARKET_FILE.read_text(encoding="utf-8"))
        hsi = (data.get("symbols") or {}).get("^HSI") or {}
        bars = hsi.get("bars") or []
        return [b for b in bars if isinstance(b, dict) and b.get("date") and b.get("close")]
    except Exception:
        return []


def load_previous_json(path: Path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def second_last_business_day(year: int, month: int) -> datetime.date:
    last_day = calendar.monthrange(year, month)[1]
    d = datetime.date(year, month, last_day)
    biz = []
    while len(biz) < 2:
        if d.weekday() < 5:
            biz.append(d)
        d -= datetime.timedelta(days=1)
    return biz[1]


def parse_hkex_num(tok: str) -> Optional[float]:
    t = tok.replace(",", "").strip()
    if not t or t in ("-", "--", "N/A"):
        return None
    try:
        return float(t)
    except ValueError:
        return None


# ==============================================================================
# 1. HKEX HSI OPTIONS DAILY MARKET REPORT PARSER (hsioYYMMDD.htm)
# ==============================================================================
def parse_hsio_htm(html_text: str, as_of_date: str, main_hsi_close: Optional[float]) -> Optional[Dict[str, Any]]:
    """
    Parse official HKEX HSI Options Daily Market Report (hsioYYMMDD.htm).
    Verified HKEX numeric-tail columns after (CONTRACT_MONTH STRIKE C/P):
      [0..7] Open/High/Low/Close/Price cols, [8] O.Q.P., [9] Chg, [10] IV%,
      [11..13] Day/AHFT Vol, [14] Combined Volume, [15] Open Interest (OI), [16] OI Change.
    """
    plain = re.sub(r"<[^>]+>", " ", html_text)
    months_data: Dict[str, Dict[int, Dict[str, Any]]] = {}

    # Match lines like: JAN-27  22800 C  ... (17 numeric/dash tokens)
    line_re = re.compile(r"\b([A-Z]{3}-\d{2})\s+(\d{4,5})\s+([CP])\s+(.+)")
    for raw_line in plain.splitlines():
        m = line_re.search(raw_line)
        if not m:
            continue
        m_label, strike_s, cp, tail = m.group(1), m.group(2), m.group(3), m.group(4)
        mon_abbr = m_label[:3]
        if mon_abbr not in MONTH_MAP:
            continue
        strike = int(strike_s)
        if not (10000 <= strike <= 45000):
            continue
        tokens = re.findall(r"[+-]?[\d,]+(?:\.\d+)?|-", tail)
        if len(tokens) < 16:
            continue

        # Prefer verified tail offsets from the right when >=17 tokens, fallback safely
        if len(tokens) >= 17:
            tail17 = tokens[:17]
            oqp = parse_hkex_num(tail17[8])
            iv_pct = parse_hkex_num(tail17[10])
            comb_vol = parse_hkex_num(tail17[14]) or 0.0
            oi = parse_hkex_num(tail17[15]) or 0.0
            oi_chg = parse_hkex_num(tail17[16]) or 0.0
        else:
            oqp = parse_hkex_num(tokens[8]) if len(tokens) > 8 else None
            iv_pct = parse_hkex_num(tokens[10]) if len(tokens) > 10 else None
            comb_vol = parse_hkex_num(tokens[-3]) or 0.0
            oi = parse_hkex_num(tokens[-2]) or 0.0
            oi_chg = parse_hkex_num(tokens[-1]) or 0.0

        m_bucket = months_data.setdefault(m_label, {})
        s_row = m_bucket.setdefault(strike, {
            "strike": strike, "callOi": 0, "putOi": 0,
            "callOiChg": 0, "putOiChg": 0,
            "callOqp": None, "putOqp": None,
            "callIv": None, "putIv": None,
            "callVol": 0, "putVol": 0,
        })
        if cp == "C":
            s_row["callOi"] = int(round(oi))
            s_row["callOiChg"] = int(round(oi_chg))
            s_row["callOqp"] = oqp
            s_row["callIv"] = iv_pct
            s_row["callVol"] = int(round(comb_vol))
        else:
            s_row["putOi"] = int(round(oi))
            s_row["putOiChg"] = int(round(oi_chg))
            s_row["putOqp"] = oqp
            s_row["putIv"] = iv_pct
            s_row["putVol"] = int(round(comb_vol))

    if not months_data:
        return None

    # Sort contract months chronologically
    def month_key(lbl: str) -> Tuple[int, int]:
        return (2000 + int(lbl[4:6]), MONTH_MAP[lbl[:3]])

    sorted_months = sorted(months_data.keys(), key=month_key)
    as_of_dt = datetime.date.fromisoformat(as_of_date)

    # Filter out already-expired months (expiry < as_of_date)
    active_months = []
    for ml in sorted_months:
        yr, mo = month_key(ml)
        exp_dt = second_last_business_day(yr, mo)
        tot_oi = sum(r["callOi"] + r["putOi"] for r in months_data[ml].values())
        if exp_dt >= as_of_dt and tot_oi > 0:
            active_months.append((ml, exp_dt, tot_oi))

    if not active_months:
        return None

    near_label, near_exp, near_oi = active_months[0]
    next_label, next_exp, next_oi = active_months[1] if len(active_months) > 1 else (near_label, near_exp, 0)
    near_rows = sorted(months_data[near_label].values(), key=lambda x: x["strike"])

    total_call_oi = sum(r["callOi"] for r in near_rows)
    total_put_oi = sum(r["putOi"] for r in near_rows)
    if total_call_oi <= 0 or total_put_oi <= 0:
        return None

    pcr_oi = round(total_put_oi / total_call_oi, 2)

    # Max Pain across near-month strikes
    best_mp = near_rows[0]["strike"]
    best_payout = float("inf")
    for cand in near_rows:
        k = cand["strike"]
        payout = sum(max(0, k - r["strike"]) * r["callOi"] + max(0, r["strike"] - k) * r["putOi"] for r in near_rows)
        if payout < best_payout:
            best_payout = payout
            best_mp = k

    ref_spot = main_hsi_close or float(best_mp)

    # ATM strike for IV% & Put-Call Parity basis
    atm_row = min(near_rows, key=lambda r: abs(r["strike"] - ref_spot))
    ivs = [v for v in (atm_row["callIv"], atm_row["putIv"]) if v is not None and 2.0 <= v <= 120.0]
    atm_iv = round(sum(ivs) / len(ivs), 1) if ivs else None

    parity_basis = None
    if atm_row["callOqp"] is not None and atm_row["putOqp"] is not None and main_hsi_close:
        parity_spot = atm_row["strike"] + atm_row["callOqp"] - atm_row["putOqp"]
        parity_basis = int(round(parity_spot - main_hsi_close))

    # Select 9-11 strikes around ref_spot for crisp OI wall chart
    atm_idx = min(range(len(near_rows)), key=lambda i: abs(near_rows[i]["strike"] - ref_spot))
    lo_i = max(0, atm_idx - 5)
    hi_i = min(len(near_rows), lo_i + 11)
    lo_i = max(0, hi_i - 11)
    chart_strikes = [
        {"strike": r["strike"], "callOi": r["callOi"], "putOi": r["putOi"]}
        for r in near_rows[lo_i:hi_i]
    ]

    # Top UOA changes
    top_call_add = max(near_rows, key=lambda r: r["callOiChg"])
    top_put_add = max(near_rows, key=lambda r: r["putOiChg"])
    uoa_alert = (
        f"{top_call_add['strike']:,} Call OI 變動 {top_call_add['callOiChg']:+,} 張；"
        f"{top_put_add['strike']:,} Put OI 變動 {top_put_add['putOiChg']:+,} 張（HKEX {near_label}）"
    )

    roll_pct = round(next_oi / (near_oi + next_oi) * 100, 1) if (near_oi + next_oi) > 0 else 0.0

    # 95% CI only if atm_iv valid and DTE > 0
    dte = (near_exp - as_of_dt).days
    ci95_low = None
    ci95_high = None
    ci95_method = None
    ci95_expiry = None
    ci95_center = None
    if atm_iv is not None and dte > 0:
        sigma_pts = ref_spot * (atm_iv / 100.0) * math.sqrt(dte / 365.0) * 1.96
        ci95_low = int(round(ref_spot - sigma_pts))
        ci95_high = int(round(ref_spot + sigma_pts))
        ci95_method = f"BS 隱含波幅 ATM IV({atm_iv}%)×√({dte}/365)×1.96σ"
        ci95_expiry = f"{near_exp.isoformat()} ({near_label} 結算)"
        ci95_center = f"現貨收市 {int(round(ref_spot)):,}（{as_of_date}）"

    return {
        "asOfDate": as_of_date,
        "spotRef": round(ref_spot, 2),
        "ivPct": atm_iv,
        "pcrOi": pcr_oi,
        "maxPain": best_mp,
        "putCallParityBasis": parity_basis,
        "ci95Low": ci95_low,
        "ci95High": ci95_high,
        "ci95Method": ci95_method,
        "ci95Expiry": ci95_expiry,
        "ci95CenterLabel": ci95_center,
        "futuresOiDirection": "UNCLEAR",
        "breakevenPopPct": None,
        "uoaAlert": uoa_alert,
        "strikes": chart_strikes,
        "rollover": {
            "nearLabel": f"{near_label} (近月)",
            "nextLabel": f"{next_label} (下月)",
            "nearOi": near_oi,
            "nextOi": next_oi,
            "rollPct": roll_pct,
        },
    }


def run_options_job(main_hsi_close: Optional[float]) -> Dict[str, Any]:
    attempt_time = now_hkt_str()
    prev = load_previous_json(OPT_FILE)
    iv_history: List[Dict[str, Any]] = list(prev.get("ivHistory", [])) if (prev and isinstance(prev.get("ivHistory"), list)) else []
    logs: List[Dict[str, Any]] = []
    winner: Optional[Dict[str, Any]] = None
    matched_url: Optional[str] = None

    base_d = today_hkt()
    for offset in range(0, 12):
        d = base_d - datetime.timedelta(days=offset)
        if d.weekday() >= 5:
            continue
        yymmdd = d.strftime("%y%m%d")
        iso_d = d.isoformat()
        url = f"https://www.hkex.com.hk/eng/stat/dmstat/dayrpt/hsio{yymmdd}.htm"
        status, headers, body, err = http_get(url, {"Referer": "https://www.hkex.com.hk/Market-Data/Statistics/Derivatives-Market/Daily-Market-Reports"})
        waf = detect_waf(status, headers, body)
        note = waf or err or "OK"
        dbg = save_debug(DEBUG_OPT_DIR, f"hsio{yymmdd}.txt", url, status, headers, body, note)
        logs.append({"date": iso_d, "url": url, "status": status, "note": note, "debugFile": dbg, "bodyLen": len(body)})

        if status == 200 and not waf and len(body) > 2000:
            parsed = parse_hsio_htm(body, iso_d, main_hsi_close)
            if parsed is not None:
                winner = parsed
                matched_url = url
                break

    (DEBUG_OPT_DIR / "fetch_log.json").write_text(
        json.dumps({"attemptedAtHkt": attempt_time, "succeeded": winner is not None, "attempts": logs}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    if winner is not None:
        if winner.get("ivPct") is not None:
            iv_map = {x["date"]: x["ivPct"] for x in iv_history if isinstance(x, dict) and x.get("date") and x.get("ivPct") is not None}
            iv_map[winner["asOfDate"]] = winner["ivPct"]
            iv_history = [{"date": k, "ivPct": iv_map[k]} for k in sorted(iv_map.keys())[-252:]]
        iv_vals = [x["ivPct"] for x in iv_history if x.get("ivPct") is not None]
        if len(iv_vals) >= 5 and max(iv_vals) > min(iv_vals) and winner.get("ivPct") is not None:
            iv_rank = round((winner["ivPct"] - min(iv_vals)) / (max(iv_vals) - min(iv_vals)) * 100.0, 1)
            iv_rank_note = f"以 {len(iv_vals)} 個交易日 HKEX ATM IV 歷史計算"
        else:
            iv_rank = None
            iv_rank_note = f"歷史樣本僅 {len(iv_vals)} 日（需 ≥5 日方計算 IV Rank，不編造）"

        payload = {
            "fetchStatus": "ok",
            "isRealData": True,
            "source": "HKEX 恒指期權每日市場報告 (hsio)",
            "sourceUrl": matched_url,
            "asOfDate": winner["asOfDate"],
            "fetchedAtHkt": attempt_time,
            "lastAttemptAtHkt": attempt_time,
            "ivRank": iv_rank,
            "ivRankNote": iv_rank_note,
            "ivHistory": iv_history,
            **winner,
            "errorMessage": None,
        }
        OPT_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[OK][OPTIONS] HKEX hsio parsed: asOf={winner['asOfDate']}, MaxPain={winner['maxPain']}, PCR={winner['pcrOi']}, IV={winner['ivPct']}%")
        return payload

    last_reason = logs[0]["note"] if logs else "No response"
    if prev and prev.get("isRealData") is True and prev.get("asOfDate"):
        prev["fetchStatus"] = "failed_retained"
        prev["lastAttemptAtHkt"] = attempt_time
        prev["errorMessage"] = f"HKEX 期權日報抓取失敗（{last_reason}），已保留上一份真實數據（{prev['asOfDate']}）"
        OPT_FILE.write_text(json.dumps(prev, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[RETAINED][OPTIONS] Failed ({last_reason}), retained {prev['asOfDate']}")
        return prev

    payload = {
        "fetchStatus": "failed_no_real_data",
        "isRealData": False,
        "source": "HKEX 恒指期權每日市場報告 (hsio)",
        "sourceUrl": None,
        "asOfDate": None,
        "fetchedAtHkt": None,
        "lastAttemptAtHkt": attempt_time,
        "errorMessage": f"HKEX 期權日報抓取失敗（{last_reason}），且尚無歷史真實數據可保留。詳見 debug_options/fetch_log.json。",
        "ivHistory": iv_history,
    }
    OPT_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[FAIL][OPTIONS] {last_reason}")
    return payload


# ==============================================================================
# 2. HKEX SOUTHBOUND DAILY NET BUY PARSER (data_tab_daily_YYYYMMDDe.js)
# ==============================================================================
def parse_hkex_southbound_js(js_text: str, iso_date: str) -> Optional[Dict[str, Any]]:
    """Parse HKEX Mutual Market daily JS/JSON payload for SSE & SZSE Southbound net buy."""
    m = re.search(r"(\[[\s\S]+\])", js_text)
    if not m:
        return None
    try:
        arr = json.loads(m.group(1))
    except Exception:
        return None
    if not isinstance(arr, list):
        return None

    sh_buy = sh_sell = sz_buy = sz_sell = 0.0
    found_sb = False
    top10_etf_net_hkd = 0.0
    top10_etf_names: List[str] = []

    for tab in arr:
        if not isinstance(tab, dict):
            continue
        market = str(tab.get("market") or "").upper()
        if market not in ("SSE SOUTHBOUND", "SZSE SOUTHBOUND"):
            continue
        found_sb = True
        for content in (tab.get("content") or []):
            table = (content or {}).get("table") or {}
            tr_list = table.get("tr") or []
            for row in tr_list:
                td = row.get("td") or []
                if not td or not isinstance(td[0], list):
                    continue
                cells = td[0]
                if len(cells) >= 2:
                    lbl = str(cells[0]).lower()
                    val = parse_hkex_num(str(cells[1]))
                    if val is not None:
                        if "buy turnover" in lbl and "sell" not in lbl:
                            if "SSE" in market:
                                sh_buy = val
                            else:
                                sz_buy = val
                        elif "sell turnover" in lbl and "buy" not in lbl:
                            if "SSE" in market:
                                sh_sell = val
                            else:
                                sz_sell = val
                # Top 10 active stocks table rows: [rank, code, name, buy, sell, total]
                if len(cells) >= 5 and re.match(r"^\d{1,2}$", str(cells[0]).strip()):
                    code = str(cells[1]).strip().lstrip("0") or "0"
                    name = str(cells[2]).strip()
                    b_amt = parse_hkex_num(str(cells[3]))
                    s_amt = parse_hkex_num(str(cells[4]))
                    if code in HK_ETF_CODES and b_amt is not None and s_amt is not None:
                        top10_etf_net_hkd += (b_amt - s_amt)
                        top10_etf_names.append(f"{code.zfill(4)}.HK")

    if not found_sb or (sh_buy == 0 and sz_buy == 0):
        return None

    # HKEX Buy/Sell Turnover is in HKD Million -> convert to HKD Billion
    sh_net_bn = (sh_buy - sh_sell) / 1000.0
    sz_net_bn = (sz_buy - sz_sell) / 1000.0
    raw_total_bn = round(sh_net_bn + sz_net_bn, 2)
    etf_bn = round(top10_etf_net_hkd / 1e9, 2)
    non_etf_bn = round(raw_total_bn - etf_bn, 2)
    primary_weighted_bn = round(non_etf_bn + etf_bn * 0.2, 2)

    return {
        "asOfDate": iso_date,
        "shNetBn": round(sh_net_bn, 2),
        "szNetBn": round(sz_net_bn, 2),
        "rawTotalBn": raw_total_bn,
        "etfBn": etf_bn,
        "nonEtfBn": non_etf_bn,
        "primaryWeightedBn": primary_weighted_bn,
        "etfNote": (
            f"前十大成交 ETF（{', '.join(sorted(set(top10_etf_names)))}）淨額 {etf_bn:+.2f} 億；HKEX 日報僅披露十大活躍股個股買賣"
            if top10_etf_names else "當日十大活躍港股通無主流指數 ETF 上榜（etfBn 記為 0.00 億）"
        ),
    }


def run_southbound_job() -> Dict[str, Any]:
    attempt_time = now_hkt_str()
    prev = load_previous_json(SB_FILE)
    logs: List[Dict[str, Any]] = []
    winner: Optional[Dict[str, Any]] = None
    matched_url: Optional[str] = None

    base_d = today_hkt()
    for offset in range(0, 12):
        d = base_d - datetime.timedelta(days=offset)
        if d.weekday() >= 5:
            continue
        ymd = d.strftime("%Y%m%d")
        iso_d = d.isoformat()
        url = f"https://www.hkex.com.hk/eng/csm/DailyStat/data_tab_daily_{ymd}e.js"
        status, headers, body, err = http_get(url, {"Referer": "https://www.hkex.com.hk/Mutual-Market/Stock-Connect/Statistics/Historical-Daily"})
        waf = detect_waf(status, headers, body)
        note = waf or err or "OK"
        dbg = save_debug(DEBUG_SB_DIR, f"sb_{ymd}.txt", url, status, headers, body, note)
        logs.append({"date": iso_d, "url": url, "status": status, "note": note, "debugFile": dbg, "bodyLen": len(body)})

        if status == 200 and not waf and len(body) > 500:
            parsed = parse_hkex_southbound_js(body, iso_d)
            if parsed is not None:
                winner = parsed
                matched_url = url
                break

    (DEBUG_SB_DIR / "fetch_log.json").write_text(
        json.dumps({"attemptedAtHkt": attempt_time, "succeeded": winner is not None, "attempts": logs}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    if winner is not None:
        payload = {
            "fetchStatus": "ok",
            "isRealData": True,
            "source": "HKEX 港股通每日數據 (滬+深)",
            "sourceUrl": matched_url,
            "fetchedAtHkt": attempt_time,
            "lastAttemptAtHkt": attempt_time,
            **winner,
            "errorMessage": None,
        }
        SB_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[OK][SOUTHBOUND] HKEX Southbound parsed: asOf={winner['asOfDate']}, raw={winner['rawTotalBn']:+.2f}B, weighted={winner['primaryWeightedBn']:+.2f}B")
        return payload

    last_reason = logs[0]["note"] if logs else "No response"
    if prev and prev.get("isRealData") is True and prev.get("asOfDate"):
        prev["fetchStatus"] = "failed_retained"
        prev["lastAttemptAtHkt"] = attempt_time
        prev["errorMessage"] = f"HKEX 港股通抓取失敗（{last_reason}），已保留上一份真實數據（{prev['asOfDate']}）"
        SB_FILE.write_text(json.dumps(prev, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[RETAINED][SOUTHBOUND] Failed ({last_reason}), retained {prev['asOfDate']}")
        return prev

    payload = {
        "fetchStatus": "failed_no_real_data",
        "isRealData": False,
        "source": "HKEX 港股通每日數據 (滬+深)",
        "sourceUrl": None,
        "asOfDate": None,
        "fetchedAtHkt": None,
        "lastAttemptAtHkt": attempt_time,
        "errorMessage": f"HKEX 港股通抓取失敗（{last_reason}），且尚無歷史真實數據。詳見 debug_southbound/fetch_log.json。",
    }
    SB_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[FAIL][SOUTHBOUND] {last_reason}")
    return payload


# ==============================================================================
# 3. HSI TERMINAL REAL EOD WALK-FORWARD BACKTEST & FACTOR IC RECOMPUTATION
# ==============================================================================
def wma(vals: List[float], period: int) -> List[Optional[float]]:
    out: List[Optional[float]] = [None] * len(vals)
    denom = period * (period + 1) / 2.0
    for i in range(period - 1, len(vals)):
        s = sum(vals[i - period + 1 + k] * (k + 1) for k in range(period))
        out[i] = s / denom
    return out


def calc_hull_ma(closes: List[float], n: int = 20) -> List[Optional[float]]:
    half = max(2, n // 2)
    sqrt_n = max(2, int(round(math.sqrt(n))))
    w1 = wma(closes, half)
    w2 = wma(closes, n)
    raw: List[float] = []
    valid_start = n - 1
    for i in range(valid_start, len(closes)):
        raw.append(2.0 * w1[i] - w2[i])  # type: ignore
    hma_sub = wma(raw, sqrt_n)
    out: List[Optional[float]] = [None] * valid_start + hma_sub
    return out


def calc_atr14(bars: List[Dict[str, Any]], p: int = 14) -> List[Optional[float]]:
    trs = []
    for i, b in enumerate(bars):
        if i == 0:
            trs.append(b["high"] - b["low"])
        else:
            pc = bars[i - 1]["close"]
            trs.append(max(b["high"] - b["low"], abs(b["high"] - pc), abs(b["low"] - pc)))
    out: List[Optional[float]] = [None] * len(bars)
    if len(bars) < p:
        return out
    out[p - 1] = sum(trs[:p]) / p
    for i in range(p, len(bars)):
        out[i] = (out[i - 1] * (p - 1) + trs[i]) / p  # type: ignore
    return out


def calc_rsi14(closes: List[float], p: int = 14) -> List[Optional[float]]:
    out: List[Optional[float]] = [None] * len(closes)
    if len(closes) <= p:
        return out
    g = sum(max(0.0, closes[i] - closes[i - 1]) for i in range(1, p + 1)) / p
    l = sum(max(0.0, closes[i - 1] - closes[i]) for i in range(1, p + 1)) / p
    out[p] = 100.0 if l == 0 else 100.0 - 100.0 / (1.0 + g / l)
    for i in range(p + 1, len(closes)):
        d = closes[i] - closes[i - 1]
        g = (g * (p - 1) + max(0.0, d)) / p
        l = (l * (p - 1) + max(0.0, -d)) / p
        out[i] = 100.0 if l == 0 else 100.0 - 100.0 / (1.0 + g / l)
    return out


def spearman_ic(xs: List[float], ys: List[float]) -> Tuple[float, float]:
    n = len(xs)
    if n < 15:
        return 0.0, 0.0

    def rank_arr(arr: List[float]) -> List[float]:
        indexed = sorted(enumerate(arr), key=lambda t: t[1])
        ranks = [0.0] * n
        i = 0
        while i < n:
            j = i
            while j + 1 < n and indexed[j + 1][1] == indexed[i][1]:
                j += 1
            avg_r = (i + j) / 2.0 + 1.0
            for k in range(i, j + 1):
                ranks[indexed[k][0]] = avg_r
            i = j + 1
        return ranks

    rx, ry = rank_arr(xs), rank_arr(ys)
    mx, my = sum(rx) / n, sum(ry) / n
    num = sum((rx[i] - mx) * (ry[i] - my) for i in range(n))
    den = math.sqrt(sum((rx[i] - mx) ** 2 for i in range(n)) * sum((ry[i] - my) ** 2 for i in range(n)))
    ic = num / den if den > 1e-12 else 0.0
    t_stat = ic * math.sqrt((n - 2) / max(1e-9, 1.0 - ic * ic))
    return ic, t_stat


def run_terminal_recompute(bars: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if len(bars) < 80:
        print("[WARN][TERMINAL] Not enough ^HSI bars in market_data.json (<80); skipping recompute.")
        return None

    attempt_time = now_hkt_str()
    closes = [float(b["close"]) for b in bars]
    opens = [float(b["open"]) for b in bars]
    n = len(bars)
    hma = calc_hull_ma(closes, 20)
    atr = calc_atr14(bars, 14)
    rsi = calc_rsi14(closes, 14)
    sma20 = [sum(closes[i - 19:i + 1]) / 20.0 if i >= 19 else None for i in range(n)]
    sma50 = [sum(closes[i - 49:i + 1]) / 50.0 if i >= 49 else None for i in range(n)]

    # Strictly causal Walk-Forward Long-Only PA-Adaptive HullMA + 2×ATR Trailing Stop
    # Signal at day t close -> executed at day t+1 open. Cost: 3.0 pts slippage + 6.0 pts comm eq (Mini-HSI HK$10/pt -> HK$60 RT)
    start_idx = 52
    split_idx = start_idx + int((n - start_idx) * 0.60)
    cost_pts_rt = 9.0  # 3 pts slippage (1.5/side) + HK$60/contract commission (6 pts on Mini-HSI)
    in_pos = False
    entry_px = 0.0
    trail_stop = 0.0
    trades: List[Dict[str, Any]] = []
    eq = 100.0
    peak_eq = 100.0
    max_dd = 0.0
    daily_series: List[Dict[str, Any]] = []
    oos_rets: List[float] = []

    for i in range(start_idx, n - 1):
        c_i = closes[i]
        h_i, h_prev = hma[i], hma[i - 1]
        a_i = atr[i] or (c_i * 0.015)

        if in_pos:
            trail_stop = max(trail_stop, c_i - 2.0 * a_i)
            exit_sig = (c_i < trail_stop) or (h_i is not None and h_prev is not None and h_i < h_prev)
            if exit_sig:
                exit_px = opens[i + 1]
                net_pts = (exit_px - entry_px) - cost_pts_rt
                ret_pct = (net_pts / entry_px) * 100.0
                eq *= (1.0 + ret_pct / 100.0)
                trades.append({"exitIdx": i + 1, "date": bars[i + 1]["date"], "netPts": net_pts, "retPct": ret_pct, "isOos": (i + 1) >= split_idx})
                if (i + 1) >= split_idx:
                    oos_rets.append(ret_pct / 100.0)
                in_pos = False
        else:
            entry_sig = (h_i is not None and h_prev is not None and h_i > h_prev and c_i > h_i)
            if entry_sig:
                entry_px = opens[i + 1]
                trail_stop = entry_px - 2.0 * a_i
                in_pos = True

        peak_eq = max(peak_eq, eq)
        dd = ((eq - peak_eq) / peak_eq) * 100.0
        max_dd = min(max_dd, dd)
        daily_series.append({"idx": i, "date": bars[i]["date"], "eq": round(eq, 2), "dd": round(dd, 2), "isOos": i >= split_idx})

    # Leave-One-Out (remove single largest winning trade)
    best_trade = max(trades, key=lambda t: t["retPct"]) if trades else None
    loo_eq = 100.0
    loo_map: Dict[int, float] = {}
    for t in trades:
        if t is best_trade:
            continue
        loo_eq *= (1.0 + t["retPct"] / 100.0)
        loo_map[t["exitIdx"]] = loo_eq

    # Sample ~13 evenly spaced curve points for clean chart display
    sample_step = max(1, len(daily_series) // 12)
    sampled = daily_series[::sample_step]
    if sampled[-1]["idx"] != daily_series[-1]["idx"]:
        sampled.append(daily_series[-1])

    cur_loo = 100.0
    eq_curve = []
    for s in sampled:
        for t_idx in sorted(k for k in loo_map.keys() if k <= s["idx"]):
            cur_loo = loo_map[t_idx]
        eq_curve.append({
            "step": s["date"][5:],
            "isEq": None if s["isOos"] else s["eq"],
            "oosEq": s["eq"] if s["isOos"] else None,
            "looEq": round(cur_loo, 2),
            "dd": s["dd"],
        })
    # Connect IS -> OOS seam smoothly
    for k in range(1, len(eq_curve)):
        if eq_curve[k]["oosEq"] is not None and eq_curve[k - 1]["isEq"] is not None:
            eq_curve[k - 1]["oosEq"] = eq_curve[k - 1]["isEq"]
            break

    cum_ret_pct = round(eq - 100.0, 2)
    loo_ret_pct = round(loo_eq - 100.0, 2)
    total_net_pts = sum(t["netPts"] for t in trades)
    cum_pnl_hkd = round(total_net_pts * 10.0, 1)  # Mini-HSI HK$10/pt

    if len(oos_rets) >= 3:
        mean_r = sum(oos_rets) / len(oos_rets)
        var_r = sum((r - mean_r) ** 2 for r in oos_rets) / max(1, len(oos_rets) - 1)
        std_r = math.sqrt(var_r)
        oos_sharpe = round((mean_r / std_r) * math.sqrt(min(50, len(oos_rets))), 2) if std_r > 1e-9 else 0.0
    else:
        oos_sharpe = 0.0

    bh_ret = ((closes[-1] - closes[start_idx]) / closes[start_idx]) * 100.0
    bt_period = f"{bars[start_idx]['date']} ~ {bars[-1]['date']}（IS/OOS 60/40）"

    # Real Factor IC vs T+5 forward return
    horizon = 5
    factor_defs = [
        ("HullMA 斜率", lambda i: (hma[i] - hma[i - 1]) / closes[i] if (hma[i] and hma[i - 1]) else None),
        ("SMA20 偏離", lambda i: (closes[i] - sma20[i]) / sma20[i] if sma20[i] else None),
        ("2×ATR 波幅比", lambda i: -(atr[i] / closes[i]) if atr[i] else None),
        ("10日動量", lambda i: (closes[i] - closes[i - 10]) / closes[i - 10] if i >= 10 else None),
        ("SMA50 結構", lambda i: (closes[i] - sma50[i]) / sma50[i] if sma50[i] else None),
        ("RSI14 反轉", lambda i: (50.0 - rsi[i]) / 50.0 if rsi[i] is not None else None),
    ]
    factor_ics = []
    for fname, fn in factor_defs:
        xs, ys = [], []
        for i in range(start_idx, n - horizon):
            fv = fn(i)
            if fv is not None and math.isfinite(fv):
                fwd = (closes[i + horizon] - closes[i]) / closes[i]
                xs.append(fv)
                ys.append(fwd)
        ic_v, t_stat = spearman_ic(xs, ys)
        factor_ics.append({
            "name": fname,
            "ic": round(ic_v, 3),
            "tStat": round(t_stat, 2),
            "passed": bool(abs(ic_v) >= 0.04 and abs(t_stat) >= 1.96),
        })
    factor_ics.sort(key=lambda x: abs(x["ic"]), reverse=True)

    last_c = closes[-1]
    last_s20 = sma20[-1] or last_c
    last_s50 = sma50[-1] or last_c
    regime_txt = (
        "偏強上升結構（收市 > SMA20 > SMA50）" if (last_c > last_s20 and last_s20 > last_s50)
        else ("偏弱下降結構（收市 < SMA20 < SMA50）" if (last_c < last_s20 and last_s20 < last_s50)
        else "中性震盪結構・等待突破確認")
    )

    payload = {
        "fetchStatus": "ok",
        "isRealData": True,
        "source": "GitHub Actions 由 market_data.json (^HSI EOD) 自動重算",
        "asOfDate": bars[-1]["date"],
        "computedAtHkt": attempt_time,
        "updateMethod": "GitHub Actions 每日自動讀取 market_data.json (^HSI 日線) 執行因果 Walk-Forward 回測與 T+5 Spearman IC 計算",
        "updateFrequency": "每交易日港股盤後（19:15 / 21:30 HKT）自動重算",
        "version": "HSI Futures Research Terminal (EOD Auto-Recompute)",
        "regimeSummary": regime_txt,
        "strategyName": "PA-Adaptive HullMA(20) + 2×ATR(14) Trailing Stop（日線多頭）",
        "backtestPeriod": bt_period,
        "costAssumption": "雙邊 3 點滑點＋HK$60 佣金/張（小恒指 HK$10/點口徑）",
        "benchmark": f"^HSI Buy & Hold {bh_ret:+.2f}%（同期間基準）",
        "icSamplePeriod": f"{bars[start_idx]['date']} ~ {bars[-1 - horizon]['date']}（{n - horizon - start_idx} 個交易日）",
        "icHorizon": "T+5 交易日前瞻收益（Spearman 秩相關）",
        "icSignificance": "雙門檻 |IC| ≥ 0.04 且 |t-stat| ≥ 1.96 (p < 0.05)",
        "totalTrades": len(trades),
        "cumReturnPct": cum_ret_pct,
        "cumPnlHkd": cum_pnl_hkd,
        "oosSharpe": oos_sharpe,
        "maxDrawdownPct": round(max_dd, 2),
        "looReturnPct": loo_ret_pct,
        "equityCurve": eq_curve,
        "factorICs": factor_ics,
    }
    TERM_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[OK][TERMINAL] Recomputed from ^HSI EOD (asOf={payload['asOfDate']}, trades={len(trades)}, ret={cum_ret_pct:+.2f}%, LOO={loo_ret_pct:+.2f}%)")
    return payload


def main() -> None:
    hsi_bars = load_hsi_bars()
    main_hsi_close = float(hsi_bars[-1]["close"]) if hsi_bars else None
    run_options_job(main_hsi_close)
    run_southbound_job()
    run_terminal_recompute(hsi_bars)


if __name__ == "__main__":
    main()
