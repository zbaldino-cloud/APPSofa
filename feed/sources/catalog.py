"""Additional macOS titles. No release date or CVE is inferred from a package upload."""
import html
import json
import logging
import re
from datetime import datetime
from urllib.request import Request, urlopen

SLACK = "https://slack.com/release-notes/mac"
DRIVE = "https://support.google.com/a/answer/7577057?hl=en"
ACROBAT = "https://www.adobe.com/devnet-docs/acrobatetk/tools/ReleaseNotesDC/index.html"
CASK = "https://formulae.brew.sh/api/cask/{}.json"

# Reviewed macOS releases. Keep the product year pinned for Creative Cloud.
# On a new APSB, verify the Solution AND Affected Versions tables before adding
# a Mac build alias or including the advisory's CVEs.
TITLES = {
    "Slack": ("com.tinyspeck.slackmacgap", "Slack", "4.53.304"),
    "Google Drive": ("com.google.drivefs", "Google Drive", "135.0.1"),
    "Grammarly Desktop": ("com.grammarly.ProjectLlama", "Grammarly Desktop", "1.219.1"),
    "Adobe Illustrator 2025": ("com.adobe.illustrator", "Adobe Illustrator 2025/Adobe Illustrator", "29.8.11"),
    "Adobe InDesign 2026": ("com.adobe.InDesign", "Adobe InDesign 2026/Adobe InDesign 2026", "21.6.1"),
    "Adobe Dreamweaver 2021": ("com.adobe.Dreamweaver", "Adobe Dreamweaver 2021/Adobe Dreamweaver 2021", "21.8.3.16011"),
    "Adobe Acrobat DC Continuous": ("com.adobe.Acrobat.Pro", "Adobe Acrobat DC/Adobe Acrobat", "26.003.22210"),
}


def fetch(url):
    with urlopen(Request(url, headers={"User-Agent": "AppSOFA/1.0"}), timeout=12) as res:
        return res.read().decode("utf-8")


def text(raw):
    raw = re.sub(r"<(script|style)\b.*?</\1>", " ", raw, flags=re.S | re.I)
    return " ".join(html.unescape(re.sub(r"<[^>]*>", " ", raw)).split())


def numbers(version):
    return tuple(map(int, version.split(".")))


def release(version, day, url, cves=(), aliases=()):
    return dict(Version=version, MacVersions=[version, *aliases], ReleaseDate=day,
                CVEs=list(cves), SourceURL=url, PlatformEvidence="ExplicitMac")


def notes(url, raw):
    page = text(raw)
    if url == SLACK:
        pairs = re.findall(r"Slack (\d+\.\d+\.\d+) ([A-Z][a-z]+ \d{1,2}, \d{4})", page)
    elif url == DRIVE:
        pairs = [(v, d) for d, v in re.findall(
            r"([A-Z][a-z]+ \d{1,2}, \d{4}) .{0,110}?macOS: Version (\d+(?:\.\d+)+)", page)]
    else:
        pairs = re.findall(r"(\d+\.\d+\.\d+) (?:Planned|Optional|Out of cycle) update, ([A-Z][a-z]+ \d{1,2}, \d{4})", page)
    for version, day in pairs[:12]:
        for fmt in ("%B %d, %Y", "%b %d, %Y"):
            try:
                yield release(version, datetime.strptime(day, fmt).date().isoformat(), url)
                break
            except ValueError:
                continue


def applications(read=fetch):
    from feed.sources.adobe_reviewed import BULLETINS
    apps = {name: dict(Name=name, BundleID=bundle, ApplicationPath=f"/Applications/{path}.app",
                       LatestVersion=version, MinimumSecureVersion=None, SecurityReleases=[])
            for name, (bundle, path, version) in TITLES.items()}

    def track(app, version):
        if re.fullmatch(r"\d+(?:\.\d+)+", version) and numbers(version) > numbers(app["LatestVersion"]):
            app["LatestVersion"] = version

    for name, version, day, url, aliases, issues in BULLETINS:
        cves = [dict(CVE=cve, Severity=severity) for severity, ids in issues.items() for cve in ids]
        apps[name]["SecurityReleases"].append(release(version, day, url, cves, aliases))

    for name, url in (("Slack", SLACK), ("Google Drive", DRIVE), ("Adobe Acrobat DC Continuous", ACROBAT)):
        app = apps[name]
        try:
            rows = list(notes(url, read(url)))
            if not rows:
                raise ValueError("No dated releases")
            for row in rows:
                track(app, row["Version"])
                if not any(row["Version"] in old["MacVersions"] for old in app["SecurityReleases"]):
                    app["SecurityReleases"].append(row)
        except Exception as exc:
            logging.warning("%s release notes unavailable: %s", name, exc)

    # Package indexes supply versions only. Do not assign cask dates to vendor releases.
    for name, slug in (("Google Drive", "google-drive"), ("Grammarly Desktop", "grammarly-desktop")):
        try:
            version = json.loads(read(CASK.format(slug)))["version"]
            if name == "Grammarly Desktop" and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", version):
                version = version.rsplit(".", 1)[0]
            track(apps[name], version)
        except Exception as exc:
            logging.warning("%s version lookup unavailable: %s", name, exc)
    for app in apps.values():
        app["SecurityReleases"].sort(key=lambda row: numbers(row["Version"]), reverse=True)
    return list(apps.values())
