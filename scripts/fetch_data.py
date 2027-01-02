import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import quote_plus
import requests

API_KEY = os.environ.get("RANSOMWARE_API_KEY", "")
OUTPUT_FILE = "data.json"
CURATED_FILE = "data/major_incidents.json"
ACTIVE_YEARS = ("2026", "2027")

HEADERS = {"User-Agent": "CanadaCyberTracker/1.0 (+https://github.com)"}


def load_json(path, default):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return default
    return default


def strip_html(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text or "").strip()


def make_id(prefix: str, unique_str: str) -> str:
    digest = hashlib.md5(unique_str.encode("utf-8", errors="ignore")).hexdigest()[:10]
    return f"{prefix}-{digest}"


def parse_rss_date(date_str: str) -> str:
    if not date_str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")
    try:
        return parsedate_to_datetime(date_str).strftime("%Y-%m-%d")
    except Exception:
        return date_str[:10]


def infer_sector(name: str, desc: str) -> str:
    text = f"{name} {desc}".lower()
    if any(k in text for k in ["university", "college", "school", "academy", "education", "district"]):
        return "Education"
    if any(k in text for k in ["hospital", "health", "clinic", "medical", "dental", "care"]):
        return "Healthcare"
    if any(k in text for k in [
        "city of", "town of", "region of", "government", "ministry", "municipal",
        "alberta", "ontario", "quebec", "canada", "police", "elections", "cyber centre"
    ]):
        return "Government & Public"
    if any(k in text for k in ["financial", "wealth", "insurance", "bank", "credit", "capital", "accounting"]):
        return "Financial & Insurance"
    if any(k in text for k in ["manufacturing", "industrial", "steel", "packaging", "engineering", "logistics"]):
        return "Manufacturing & Supply"
    return "Commercial & Tech"


def fetch_ca_ransomware():
    if not API_KEY:
        print("Warning: RANSOMWARE_API_KEY not set; skipping Ransomware.live.")
        return []

    url = "https://api-pro.ransomware.live/victims?country=CA"
    headers = {"X-API-KEY": API_KEY, "Accept": "application/json"}
    try:
        resp = requests.get(url, headers=headers, timeout=30)
        resp.raise_for_status()
        payload = resp.json()
        raw_items = payload.get("victims", []) if isinstance(payload, dict) else payload
    except Exception as e:
        print(f"Ransomware.live error: {e}")
        return []

    normalized = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        discovered = (item.get("discovered") or item.get("attackdate") or "")[:10]
        if not discovered.startswith(ACTIVE_YEARS):
            continue

        victim = item.get("victim") or item.get("post_title") or "Unknown Canadian Entity"
        group = item.get("group") or "Undisclosed Actor"
        desc = (item.get("description") or "").strip()
        sector = infer_sector(victim, desc)
        is_major = sector in ["Government & Public", "Healthcare", "Education"] or "gb" in desc.lower()

        extra = item.get("extrainfos")
        records = extra.get("data_size", "Under investigation") if isinstance(extra, dict) else "Under investigation"

        normalized.append({
            "id": make_id("rw", f"{victim}-{discovered}"),
            "date": discovered,
            "organization": victim,
            "sector": sector,
            "type": f"Ransomware / Extortion ({group})",
            "severity": "Critical" if is_major else "High",
            "major": is_major,
            "estImpactCad": 3500000 if is_major else 850000,
            "records": records,
            "summary": desc[:320] if desc else f"Listed on {group} leak infrastructure targeting Canadian operations."
        })
    print(f"Fetched {len(normalized)} Ransomware.live CA records.")
    return normalized


def fetch_cccs_rss():
    """Official Canadian Centre for Cyber Security alerts & advisories feed."""
    url = "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en"
    items = []
    try:
        resp = requests.get(url, headers=HEADERS, timeout=25)
        resp.raise_for_status()
        root = ET.fromstring(resp.content)
        for entry in root.findall(".//item")[:40]:
            title = (entry.findtext("title") or "").strip()
            link = (entry.findtext("link") or "").strip()
            desc = strip_html(entry.findtext("description") or "")
            pub_date = parse_rss_date(entry.findtext("pubDate") or "")
            if not pub_date.startswith(ACTIVE_YEARS):
                continue

            is_alert = "alert" in title.lower()
            items.append({
                "id": make_id("cccs", title + pub_date),
                "date": pub_date,
                "organization": f"CCCS: {title[:90]}",
                "sector": "Government & Public",
                "type": "Federal Alert" if is_alert else "Federal Advisory",
                "severity": "Critical" if is_alert else "Medium",
                "major": is_alert,
                "estImpactCad": 0,
                "records": "Official federal bulletin",
                "url": link,
                "summary": f"{desc[:260]} ({link})" if link else desc[:300]
            })
    except Exception as e:
        print(f"CCCS RSS error: {e}")
    print(f"Fetched {len(items)} CCCS RSS records.")
    return items


def fetch_canada_news_rss():
    """Scrapes Google News Canada RSS for corporate, federal, and provincial breaches."""
    queries = [
        '("data breach" OR "cybersecurity incident" OR "cyberattack") AND Canada',
        '("unauthorized access" OR "ransomware") AND (Canada OR Alberta OR Ontario OR BC OR Quebec)'
    ]
    seen = set()
    items = []
    for q in queries:
        url = f"https://news.google.com/rss/search?q={quote_plus(q)}&hl=en-CA&gl=CA&ceid=CA:en"
        try:
            resp = requests.get(url, headers=HEADERS, timeout=25)
            resp.raise_for_status()
            root = ET.fromstring(resp.content)
            for entry in root.findall(".//item")[:50]:
                title = (entry.findtext("title") or "").strip()
                link = (entry.findtext("link") or "").strip()
                pub_date = parse_rss_date(entry.findtext("pubDate") or "")
                source = entry.findtext("source") or "Canadian News"
                if not pub_date.startswith(ACTIVE_YEARS):
                    continue

                norm_key = title.lower()[:60]
                if norm_key in seen:
                    continue
                seen.add(norm_key)

                clean_title = title.rsplit(" - ", 1)[0].strip() if " - " in title else title
                sector = infer_sector(clean_title, "")

                items.append({
                    "id": make_id("news", clean_title + pub_date),
                    "date": pub_date,
                    "organization": clean_title[:100],
                    "sector": sector,
                    "type": f"Disclosed Incident / News ({source})",
                    "severity": "High",
                    "major": True,
                    "estImpactCad": 2500000,
                    "records": f"Source: {source}",
                    "url": link,
                    "summary": f"Reported by {source} on {pub_date}. Full coverage: {link}"
                })
        except Exception as e:
            print(f"News RSS error for query '{q}': {e}")
    print(f"Fetched {len(items)} Canadian breach news records.")
    return items


def main():
    existing_data = load_json(OUTPUT_FILE, {})
    existing_incidents = existing_data.get("incidents", [])
    existing_news = existing_data.get("news", [])

    # Drop any old RSS/news rows that previously got mixed into existing_incidents
    clean_existing_incidents = [
        i for i in existing_incidents
        if isinstance(i, dict) and not str(i.get("id", "")).startswith(("news-", "cccs-"))
    ]

    curated = load_json(CURATED_FILE, [])
    live_rw = fetch_ca_ransomware()
    cccs = fetch_cccs_rss()
    news = fetch_canada_news_rss()

    # 1. Verified incidents only (for stats, charts, and Organization table)
    incident_map = {}
    for entry in clean_existing_incidents + curated + live_rw:
        if isinstance(entry, dict) and entry.get("id"):
            incident_map[entry["id"]] = entry
    all_incidents = sorted(incident_map.values(), key=lambda x: x.get("date", ""), reverse=True)

    # 2. Separate news stories & federal advisories
    news_map = {}
    for entry in existing_news + cccs + news:
        if isinstance(entry, dict) and entry.get("id"):
            news_map[entry["id"]] = entry
    all_news = sorted(news_map.values(), key=lambda x: x.get("date", ""), reverse=True)

    payload = {
        "lastUpdatedUtc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "count": len(all_incidents),
        "newsCount": len(all_news),
        "incidents": all_incidents,
        "news": all_news
    }

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print(f"Saved {len(all_incidents)} incidents and {len(all_news)} news/advisory items to {OUTPUT_FILE}.")


if __name__ == "__main__":
    main()
