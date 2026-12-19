"""Optional CVE lookup: ask the NVD which known CVEs affect a detected
product + version. Only runs when the user passes --cve.

This never sends anything about the target to the NVD except the generic CPE
string of the software (e.g. "cpe:2.3:a:nginx:nginx") — no URL, host or any
detail of the scanned site.

Correctness note: NVD's virtual matching also returns CVEs that were filed
with an unbounded wildcard version (they nominally match *every* version of a
product). Reporting those against a current release produces false positives,
so every candidate is re-checked here against the CVE's own configured version
ranges, and a CVE is kept only when the detected version provably falls inside
an explicit range or equals an exact pinned version.
"""

from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlencode

from . import __version__

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = f"webstack/{__version__}"


@dataclass
class CVERef:
    id: str
    cvss: float | None
    severity: str
    summary: str
    published: str = ""

    @property
    def url(self) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{self.id}"


# --------------------------------------------------------------------------- #
# Version comparison (good enough for CVE range checks; not full semver/PEP440)
# --------------------------------------------------------------------------- #
def version_tuple(value: str) -> tuple:
    """A comparable key for a version string.

    Leading numeric parts are the release (e.g. 7.3.1). Once a non-numeric
    part appears, the rest is treated as a pre-release/build suffix, and a
    plain release always sorts ABOVE its pre-releases (7.3 > 7.3-alpha).
    Good enough for CVE range checks; not a full semver/PEP 440 implementation.
    """
    parts = re.split(r"[.\-+~_]", value.strip().lower())
    release: list[int] = []
    pre: list[tuple] = []
    in_pre = False
    for part in parts:
        if not part:
            continue
        if not in_pre and part.isdigit():
            release.append(int(part))
            continue
        in_pre = True
        for tok in re.findall(r"\d+|[a-z]+", part):
            pre.append((1, int(tok), "") if tok.isdigit() else (0, 0, tok))
    # flag 1 (no pre) sorts above flag 0 (has pre) at the same release level.
    return (tuple(release), 0 if pre else 1, tuple(pre))


def _match_includes_version(cm: dict, version: str) -> bool:
    """True if a cpeMatch's version constraints provably include ``version``."""
    criteria = cm.get("criteria", "").split(":")
    cpe_ver = criteria[5] if len(criteria) > 5 else "*"
    bounds = {
        "si": cm.get("versionStartIncluding"),
        "se": cm.get("versionStartExcluding"),
        "ei": cm.get("versionEndIncluding"),
        "ee": cm.get("versionEndExcluding"),
    }
    if not any(bounds.values()):
        # No range given. Only an exact, specific CPE version is a real match;
        # a wildcard ("*"/"-") means "all versions", which we do NOT trust.
        if cpe_ver in ("*", "-", ""):
            return False
        return version_tuple(cpe_ver) == version_tuple(version)
    v = version_tuple(version)
    if bounds["si"] and v < version_tuple(bounds["si"]):
        return False
    if bounds["se"] and v <= version_tuple(bounds["se"]):
        return False
    if bounds["ei"] and v > version_tuple(bounds["ei"]):
        return False
    if bounds["ee"] and v >= version_tuple(bounds["ee"]):
        return False
    return True


def cve_affects(cve: dict, product_cpe: str, version: str) -> bool:
    """Does this CVE's configuration cover ``product_cpe`` at ``version``?"""
    needle = f":{product_cpe}:"
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for cm in node.get("cpeMatch", []):
                if cm.get("vulnerable") and needle in cm.get("criteria", ""):
                    if _match_includes_version(cm, version):
                        return True
    return False


def _best_score(metrics: dict) -> tuple[float | None, str]:
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            data = entry.get("cvssData") or {}
            if data.get("baseScore") is not None:
                sev = data.get("baseSeverity") or entry.get("baseSeverity") or ""
                return float(data["baseScore"]), sev.upper()
    return None, ""


def select_cves(vulnerabilities: list, product_cpe: str, version: str, limit: int) -> list[CVERef]:
    refs = []
    for item in vulnerabilities:
        cve = item.get("cve", {})
        if not cve_affects(cve, product_cpe, version):
            continue
        score, severity = _best_score(cve.get("metrics") or {})
        summary = next((d["value"] for d in cve.get("descriptions", [])
                        if d.get("lang") == "en"), "")
        refs.append(CVERef(cve["id"], score, severity, " ".join(summary.split()),
                           (cve.get("published") or "")[:10]))
    refs.sort(key=lambda r: (r.published, r.cvss or 0), reverse=True)
    return refs[:limit]


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #
def _context() -> ssl.SSLContext:
    try:
        import truststore  # type: ignore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        return ssl.create_default_context()


class NVDError(RuntimeError):
    pass


class NVDClient:
    def __init__(self, api_key: str | None = None, timeout: float = 45.0):
        self.api_key = api_key
        self.timeout = timeout
        self._ctx = _context()
        self._gap = 0.7 if api_key else 6.2
        self._last = 0.0

    def _get(self, query: str) -> dict:
        wait = self._gap - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        request = urllib.request.Request(f"{NVD_URL}?{query}", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=self._ctx) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as err:
            raise NVDError(f"NVD returned HTTP {err.code}") from err
        except (urllib.error.URLError, TimeoutError) as err:
            raise NVDError(f"could not reach NVD: {err}") from err
        finally:
            self._last = time.monotonic()

    def cves_for(self, cpe_prefix: str, version: str, limit: int = 8) -> list[CVERef]:
        """Known CVEs affecting ``vendor:product`` at exactly ``version``."""
        if cpe_prefix.count(":") != 1 or not version:
            return []
        cpe = f"cpe:2.3:a:{cpe_prefix}:{version}:*:*:*:*:*:*:*"
        data = self._get(urlencode({"virtualMatchString": cpe, "resultsPerPage": 200}))
        return select_cves(data.get("vulnerabilities", []), cpe_prefix, version, limit)
