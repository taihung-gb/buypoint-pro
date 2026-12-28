#!/usr/bin/env python3
"""
BuyPoint Pro v2 — GitHub Actions Live EOD Market Data Fetcher
Fetches daily OHLCV for 3 Core Indices (^HSI, ^IXIC, ^DJI) + HK & US Stocks
Directly from Yahoo Finance v8 Chart API (with Stooq CSV fallback).
Zero external pip dependencies — runs cleanly on Python 3.9+ / GitHub Actions.
"""

import csv
import datetime as dt
import io
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

OUTPUT_FILE = Path("market_data.json")
MAX_BARS = 360

# Default watchlist (Indices + HKEX + US)
DEFAULT_SYMBOLS = [
    # Three Core Indices
    ("^HSI", "恒生指數"),
    ("^IXIC", "納斯達克綜合指數"),
    ("^DJI", "道瓊斯工業平均指數"),
    # Hong Kong Stocks (HKEX)
    ("0700.HK", "騰訊控股"),
    ("9988.HK", "阿里巴巴-W"),
    ("2800.HK", "盈富基金"),
    ("3690.HK", "美團-W"),
    ("1810.HK", "小米集團-W"),
    ("0005.HK", "滙豐控股"),
    ("0941.HK", "中國移動"),
    ("1299.HK", "友邦保險"),
    # US Stocks & ETF
    ("NVDA", "NVIDIA Corp."),
    ("AAPL", "Apple Inc."),
    ("TSLA", "Tesla Inc."),
    ("MSFT", "Microsoft Corp."),
    ("QQQ", "Invesco QQQ Trust"),
    ("AMZN", "Amazon.com Inc."),
    ("META", "Meta Platforms Inc."),
    ("GOOGL", "Alphabet Inc."),
]

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "application/json,text/plain,*/*",
    "Accept-Language": "en-US,en;q=0.9",
}


def round_price(val: float) -> float:
    return round(val, 3) if val < 10 else round(val, 2)


def normalize_symbol(raw: str) -> str:
    s = (raw or "").strip().upper()
    if not s:
        return ""
    aliases = {
        "HSI": "^HSI", "HK50": "^HSI", "HSI.INDX": "^HSI", "恒指": "^HSI", "恆指": "^HSI",
        "IXIC": "^IXIC", "NASDAQ": "^IXIC", "IXIC.INDX": "^IXIC", "納指": "^IXIC",
        "DJI": "^DJI", "DJIA": "^DJI", "US30": "^DJI", "DJI.INDX": "^DJI", "道指": "^DJI",
    }
    if s in aliases:
        return aliases[s]
    if re.fullmatch(r"\d{1,5}", s):
        return (s.lstrip("0") or "0").zfill(4) + ".HK"
    if re.fullmatch(r"\d{1,5}\.HK", s):
        num = s[:-3].lstrip("0") or "0"
        return num.zfill(4) + ".HK"
    if s.endswith(".US"):
        return s[:-3]
    return s


def to_stooq_symbol(symbol: str) -> str:
    if symbol == "^HSI":
        return "^hsi"
    if symbol == "^IXIC":
        return "^ndq"
    if symbol == "^DJI":
        return "^dji"
    if symbol.endswith(".HK"):
        code = int(symbol[:-3])
        return f"{code}.hk"
    return f"{symbol.lower()}.us"


def http_get_text(url: str, timeout: int = 15, retries: int = 2) -> str:
    last_err = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=HEADERS)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                return raw.decode("utf-8", errors="replace")
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(1.2 * (attempt + 1))
    raise RuntimeError(f"HTTP fetch failed: {last_err}")


def parse_yahoo_chart_json(raw_text: str, default_name: str):
    payload = json.loads(raw_text)
    results = (payload.get("chart") or {}).get("result") or []
    if not results:
        err = (payload.get("chart") or {}).get("error")
        raise ValueError(f"Yahoo returned empty result: {err}")

    r = results[0]
    timestamps = r.get("timestamp") or []
    quotes = ((r.get("indicators") or {}).get("quote") or [{}])[0]
    opens = quotes.get("open") or []
    highs = quotes.get("high") or []
    lows = quotes.get("low") or []
    closes = quotes.get("close") or []
    volumes = quotes.get("volume") or []

    by_date = {}
    for i, ts in enumerate(timestamps):
        if i >= len(closes):
            continue
        c = closes[i]
        if c is None or not isinstance(c, (int, float)) or not math.isfinite(c) or c <= 0:
            continue
        date_str = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%d")
        o = opens[i] if i < len(opens) and isinstance(opens[i], (int, float)) and math.isfinite(opens[i]) and opens[i] > 0 else c
        h = highs[i] if i < len(highs) and isinstance(highs[i], (int, float)) and math.isfinite(highs[i]) and highs[i] > 0 else max(o, c)
        l = lows[i] if i < len(lows) and isinstance(lows[i], (int, float)) and math.isfinite(lows[i]) and lows[i] > 0 else min(o, c)
        v = volumes[i] if i < len(volumes) and isinstance(volumes[i], (int, float)) and math.isfinite(volumes[i]) and volumes[i] >= 0 else 0

        by_date[date_str] = {
            "date": date_str,
            "open": round_price(float(o)),
            "high": round_price(float(max(h, o, c))),
            "low": round_price(float(min(l, o, c))),
            "close": round_price(float(c)),
            "volume": int(round(v)),
        }

    bars = [by_date[k] for k in sorted(by_date.keys())][-MAX_BARS:]
    if len(bars) < 25:
        raise ValueError(f"Yahoo valid bars too few ({len(bars)})")

    meta = r.get("meta") or {}
    name = default_name or meta.get("shortName") or meta.get("longName") or meta.get("symbol") or ""
    return bars, name


def parse_stooq_csv(raw_text: str):
    if not raw_text or "Date,Open" not in raw_text[:120]:
        raise ValueError("Stooq returned invalid or empty CSV")
    reader = csv.DictReader(io.StringIO(raw_text))
    by_date = {}
    for row in reader:
        d = (row.get("Date") or "").strip()
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d):
            continue
        try:
            c = float(row.get("Close") or "")
            if not math.isfinite(c) or c <= 0:
                continue
            o = float(row.get("Open") or c)
            h = float(row.get("High") or max(o, c))
            l = float(row.get("Low") or min(o, c))
            v = int(round(float(row.get("Volume") or 0)))
        except ValueError:
            continue
        by_date[d] = {
            "date": d,
            "open": round_price(o),
            "high": round_price(max(h, o, c)),
            "low": round_price(min(l, o, c)),
            "close": round_price(c),
            "volume": max(0, v),
        }
    bars = [by_date[k] for k in sorted(by_date.keys())][-MAX_BARS:]
    if len(bars) < 25:
        raise ValueError(f"Stooq valid bars too few ({len(bars)})")
    return bars


def fetch_symbol(symbol: str, default_name: str):
    encoded = urllib.parse.quote(symbol, safe="")
    yahoo_urls = [
        f"https://query1.finance.yahoo.com/v8/finance/chart/{encoded}?range=18mo&interval=1d",
        f"https://query2.finance.yahoo.com/v8/finance/chart/{encoded}?range=18mo&interval=1d",
    ]
    errors = []
    for url in yahoo_urls:
        try:
            text = http_get_text(url, timeout=15, retries=1)
            bars, name = parse_yahoo_chart_json(text, default_name)
            return {
                "symbol": symbol,
                "name": name or default_name or symbol,
                "source": "Yahoo Finance",
                "latestDate": bars[-1]["date"],
                "latestClose": bars[-1]["close"],
                "barCount": len(bars),
                "bars": bars,
            }
        except Exception as exc:
            errors.append(f"Yahoo: {exc}")

    # Fallback to Stooq
    try:
        stooq_sym = to_stooq_symbol(symbol)
        url = f"https://stooq.com/q/d/l/?s={urllib.parse.quote(stooq_sym, safe='')}&i=d"
        text = http_get_text(url, timeout=15, retries=1)
        bars = parse_stooq_csv(text)
        return {
            "symbol": symbol,
            "name": default_name or symbol,
            "source": "Stooq",
            "latestDate": bars[-1]["date"],
            "latestClose": bars[-1]["close"],
            "barCount": len(bars),
            "bars": bars,
        }
    except Exception as exc:
        errors.append(f"Stooq: {exc}")

    raise RuntimeError(" | ".join(errors))


def load_existing_cache():
    if not OUTPUT_FILE.exists():
        return {}
    try:
        data = json.loads(OUTPUT_FILE.read_text(encoding="utf-8"))
        return data.get("symbols") or {}
    except Exception:
        return {}


def main():
    watchlist = dict(DEFAULT_SYMBOLS)

    # Optional extra symbols from workflow_dispatch input or environment
    extra_raw = os.environ.get("EXTRA_SYMBOLS", "").strip()
    if extra_raw:
        for token in re.split(r"[,;\s]+", extra_raw):
            sym = normalize_symbol(token)
            if sym and sym not in watchlist:
                watchlist[sym] = sym

    existing_symbols = load_existing_cache()
    now_utc = dt.datetime.now(dt.timezone.utc)
    now_hkt = now_utc + dt.timedelta(hours=8)

    out_symbols = {}
    errors = {}
    ok_count = 0

    for sym, label in watchlist.items():
        try:
            item = fetch_symbol(sym, label)
            out_symbols[sym] = item
            ok_count += 1
            print(f"[OK]   {sym:<10} {item['latestDate']}  close={item['latestClose']}  bars={item['barCount']}  ({item['source']})")
        except Exception as exc:
            errors[sym] = str(exc)
            print(f"[WARN] {sym:<10} fetch failed: {exc}", file=sys.stderr)
            if sym in existing_symbols:
                out_symbols[sym] = existing_symbols[sym]
                print(f"[KEEP] {sym:<10} preserved previous cached bars ({existing_symbols[sym].get('latestDate')})")
        time.sleep(0.35)

    core_ok = sum(1 for k in ("^HSI", "^IXIC", "^DJI") if k in out_symbols)
    if core_ok == 0:
        print("[ERROR] All 3 core indices failed and no cached data exists.", file=sys.stderr)
        sys.exit(1)

    payload = {
        "schemaVersion": "1.0",
        "generatedAtUtc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generatedAtHkt": now_hkt.strftime("%Y-%m-%d %H:%M HKT"),
        "generator": "GitHub Actions (fetch_market_data.py)",
        "symbolCount": len(out_symbols),
        "liveFetchedCount": ok_count,
        "symbols": out_symbols,
        "errors": errors,
    }

    tmp_path = OUTPUT_FILE.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    tmp_path.replace(OUTPUT_FILE)
    print(f"\nSaved {OUTPUT_FILE} ({OUTPUT_FILE.stat().st_size:,} bytes) | live={ok_count}/{len(watchlist)} | total_saved={len(out_symbols)}")


if __name__ == "__main__":
    main()
