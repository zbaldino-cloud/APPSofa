# Additional macOS catalog coverage

The v1 feed uses the same names as the Jamf notification client. Slack, Drive
and Acrobat release notes are read on each build. Homebrew cask metadata
supplements Drive and Grammarly version discovery. For Grammarly the fourth
component is omitted to match the short version. The reviewed versions in
TITLES are fallback observations and may lag vendor releases. Check build
warnings for unavailable sources.

Dated notes can have empty CVEs. This means no matched CVE evidence, not
a clean security result. An empty SecurityReleases list means no dated match.
Never treat a missing MinimumSecureVersion as a compliance verdict. Check
MacVersions for an exact match before using a date or security record.
Drive 135.0 notes are not attributed to 135.0.1. The Illustrator APSB26-131
solution lists macOS but its affected versions table lists Windows only.

Adobe security records are curated in sources/adobe_reviewed.py. For each new
bulletin, verify the product track, affected platforms, fixed versions and
publication date against the vendor advisory. Add a row and its CVE severity
groups plus any verified build aliases. Update the current version in TITLES
for the pinned Creative Cloud tracks. Keep earlier rows for older deployments.
CISA KEV membership is recalculated during the build. Release discovery alone
does not establish whether a new version fixes a vulnerability.

Run python3 -m unittest discover -s feed/tests and python3 feed/build.py from
the repository root. The published feed must not contain tenant URLs, device
data, credentials or deployment groups.
