import json
import os
from datetime import datetime, timezone
import requests

API_KEY = os.environ.get("RANSOMWARE_API_KEY", "")
OUTPUT_FILE = "data.json"
CURATED_FILE = "data/major_incidents.json"


def load_json(path, default):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return default


def infer_sector(name: str, desc: str) -> str:
    text = f"{name} {desc}".lower()
    if any(k in text for k in ["university", "college", "school", "academy", "education", "district"]):
        return "Education"
    if any(k in text for k in ["hospital", "health", "clinic", "medical", "dental", "care"]):
        return "Healthcare"
    if any(k in text for k in ["city of", "town of", "region of", "government", "ministry", "municipal", "tribal"]):
        return "Government & Public"
    if any(k in text for k in ["financial", "wealth", "insurance", "bank", "credit", "capital", "accounting"]):
        return "Financial & Insurance"
    if any(k in text for k in ["manufacturing", "industrial", "steel", "packaging", "engineering", "logistics"]):
        return "Manufacturing & Supply"
    return "Commercial & Tech"


def fetch_ca_ransomware():
    if not API_KEY:
        print("Warning: RANSOMWARE_API_KEY not set; skipping live API pull.")
        return []

    url = "https://api-pro.ransomware.live/victims?country=CA"
    headers = {"X-API-KEY": API_KEY, "Accept": "application/json"}
    resp = requests.get(url, headers=headers, timeout=30)
    resp.raise_for_status()
    payload = resp.json()
    raw_items = payload.get("victims", []) if isinstance(payload, dict) else payload

    normalized = []
    for item in raw_items:
        discovered = (item.get("discovered") or item.get("attackdate") or "")[:10]
        if not discovered.startswith("2026"):
            continue

        victim = item.get("victim") or item.get("post_title") or "Unknown Canadian Entity"
        group = item.get("group") or "Undisclosed Actor"
        desc = (item.get("description") or "").strip()
        sector = infer_sector(victim, desc)
        is_major = sector in ["Government & Public", "Healthcare", "Education"] or "gb" in desc.lower()

        extra = item.get("extrainfos")
        records = extra.get("data_size", "Under investigation") if isinstance(extra, dict) else "Under investigation"

        normalized.append({
            "id": f"rw-{victim.lower().replace(' ', '-')[:28]}-{discovered}",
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
    return normalized


def main():
    curated = load_json(CURATED_FILE, [])
    live_rw = fetch_ca_ransomware()

    merged_map = {}
    for entry in curated + live_rw:
        merged_map[entry["id"]] = entry

    all_incidents = sorted(merged_map.values(), key=lambda x: x["date"], reverse=True)

    payload = {
        "lastUpdatedUtc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "count": len(all_incidents),
        "incidents": all_incidents
    }

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print(f"Saved {len(all_incidents)} total incidents to {OUTPUT_FILE}.")


if __name__ == "__main__":
    main()
