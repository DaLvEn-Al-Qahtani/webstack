"""Match signatures against a fetched page. No network I/O here."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .signatures import SIGNATURES, Signature


@dataclass
class Page:
    url: str
    status: int | None
    headers: list[tuple[str, str]]
    body: str
    scripts: list[str] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return None

    def set_cookie_names(self) -> list[str]:
        names = []
        for key, value in self.headers:
            if key.lower() == "set-cookie":
                names.append(value.split("=", 1)[0].strip())
        return names


@dataclass
class Detection:
    tech: str
    category: str
    versions: set[str] = field(default_factory=set)
    cpe: str = ""
    evidence: list[str] = field(default_factory=list)

    @property
    def version(self) -> str:
        # Report the most specific (longest) captured version string.
        return max(self.versions, key=len) if self.versions else ""


_GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)', re.I)
_LINK_HREF_RE = re.compile(r'<link[^>]+href=["\']([^"\']+)', re.I)


def extract_assets(body: str) -> list[str]:
    """Return script/stylesheet URLs referenced in the HTML."""
    return _SCRIPT_SRC_RE.findall(body) + _LINK_HREF_RE.findall(body)


def _candidates(page: Page, sig: Signature) -> list[str]:
    if sig.where in ("header", "header-name"):
        value = page.header(sig.key)
        return [value] if value is not None else []
    if sig.where == "cookie":
        return [n for n in page.set_cookie_names() if n.lower() == sig.key.lower()]
    if sig.where == "generator":
        return _GENERATOR_RE.findall(page.body)
    if sig.where == "script":
        return page.scripts or extract_assets(page.body)
    if sig.where == "body":
        return [page.body]
    return []


def detect(page: Page) -> list[Detection]:
    found: dict[str, Detection] = {}
    for sig in SIGNATURES:
        regex = re.compile(sig.pattern, re.I)
        for text in _candidates(page, sig):
            if text is None:
                continue
            match = regex.search(text)
            if not match:
                continue
            det = found.setdefault(sig.tech, Detection(sig.tech, sig.category, cpe=sig.cpe))
            det.cpe = det.cpe or sig.cpe
            ver = match.groupdict().get("ver") if match.groupdict() else None
            if ver:
                det.versions.add(ver)
            snippet = _snippet(sig, text, match)
            if snippet not in det.evidence:
                det.evidence.append(snippet)
            break  # one hit per signature is enough
    return sorted(found.values(), key=lambda d: (d.category, d.tech.lower()))


def _snippet(sig: Signature, text: str, match: re.Match) -> str:
    if sig.where in ("header", "header-name"):
        return f"{sig.key}: {text[:80]}"
    if sig.where == "cookie":
        return f"cookie {text}"
    if sig.where == "generator":
        return f"meta generator: {text[:80]}"
    if sig.where == "script":
        return f"asset {match.group(0)[:80]}"
    return f"body matches /{sig.pattern[:40]}/"
