"""CISA Known Exploited Vulnerabilities source."""
import json
import urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"


def fetch_kev_ids():
    for url in (KEV_URL, KEV_MIRROR):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "AppSOFA/1.0"})
            with urllib.request.urlopen(req, timeout=30) as response:
                payload = json.load(response)
            ids = {item["cveID"].upper() for item in payload["vulnerabilities"]}
            if not ids or len(ids) != payload["count"]:
                raise ValueError("Incomplete CISA KEV catalog")
            return ids
        except (OSError, KeyError, ValueError, TypeError, AttributeError):
            if url == KEV_MIRROR:
                raise
