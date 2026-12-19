"""webstack command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .cves import NVDClient, NVDError
from .detect import Detection, Page, detect
from .fetch import fetch

CATEGORY_ORDER = ["server", "language", "framework", "js-framework", "js-library",
                  "ui", "cms", "e-commerce", "cdn", "hosting", "analytics"]
COLORS = {"CRITICAL": "\033[1;31m", "HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m"}
BOLD, DIM, RESET = "\033[1m", "\033[90m", "\033[0m"


def _cat_key(cat: str) -> int:
    return CATEGORY_ORDER.index(cat) if cat in CATEGORY_ORDER else len(CATEGORY_ORDER)


def enrich_cves(dets: list[Detection], client: NVDClient) -> dict[str, list]:
    out: dict[str, list] = {}
    for det in dets:
        if det.cpe and det.version:
            try:
                refs = client.cves_for(det.cpe, det.version)
            except NVDError as err:
                print(f"warning: CVE lookup for {det.tech} failed ({err})", file=sys.stderr)
                continue
            if refs:
                out[det.tech] = refs
    return out


def render_text(page: Page, dets: list[Detection], cves: dict, color: bool) -> str:
    def paint(text, code):
        return f"{code}{text}{RESET}" if color else text

    lines = [paint(page.url, BOLD) + (f"  [{page.status}]" if page.status else ""), ""]
    if not dets:
        lines.append("No technologies fingerprinted (banners may be hidden or proxied).")
    for det in sorted(dets, key=lambda d: (_cat_key(d.category), d.tech.lower())):
        ver = paint(det.version, BOLD) if det.version else paint("version unknown", DIM)
        lines.append(f"  {det.category:12} {det.tech} {ver}")
        for ev in det.evidence[:2]:
            lines.append(paint(f"               - {ev}", DIM))
        for ref in cves.get(det.tech, []):
            sev = ref.severity or "?"
            score = f"{ref.cvss:.1f}" if ref.cvss is not None else "-"
            tag = paint(f"{sev} {score}", COLORS.get(ref.severity, ""))
            date = f" {ref.published}" if ref.published else ""
            lines.append(f"               ! {ref.id}{date}  {tag}  {ref.url}")
    if cves:
        lines += ["", paint("! CVEs are matched by product + detected version and shown newest "
                            "first. Matching is best-effort (noisy for large products like CMS "
                            "cores); confirm the exact running version and whether a patch or "
                            "distro backport already applies before acting.", DIM)]
    return "\n".join(lines)


def to_json(page: Page, dets: list[Detection], cves: dict) -> str:
    return json.dumps({
        "url": page.url,
        "status": page.status,
        "technologies": [{
            "technology": d.tech, "category": d.category,
            "version": d.version or None, "cpe": d.cpe or None,
            "evidence": d.evidence,
            "cves": [{"id": r.id, "cvss": r.cvss, "severity": r.severity, "url": r.url}
                     for r in cves.get(d.tech, [])],
        } for d in dets],
    }, indent=2, ensure_ascii=False)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="webstack",
        description="Fingerprint a website's technology stack from one GET request, "
                    "and optionally flag known-vulnerable versions via the NVD.",
        epilog="Only scan sites you own or are explicitly authorised to test.",
    )
    p.add_argument("targets", nargs="+", help="URLs or hostnames (https:// assumed)")
    p.add_argument("--cve", action="store_true",
                   help="look up known CVEs for detected product versions (queries the NVD)")
    p.add_argument("-f", "--format", choices=("text", "json"), default="text")
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    color = (not args.no_color and args.format == "text" and sys.stdout.isatty()
             and "NO_COLOR" not in os.environ)
    if color and os.name == "nt":
        os.system("")

    client = NVDClient(os.environ.get("NVD_API_KEY")) if args.cve else None
    reports, errors = [], 0
    for target in args.targets:
        try:
            page = fetch(target, args.timeout, args.insecure)
        except Exception as exc:
            errors += 1
            print(f"error: {target}: {exc}", file=sys.stderr)
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                print("hint: pip install truststore, or pass -k", file=sys.stderr)
            continue
        dets = detect(page)
        cves = enrich_cves(dets, client) if client else {}
        reports.append((page, dets, cves))

    if args.format == "json":
        print(json.dumps([json.loads(to_json(*r)) for r in reports], indent=2, ensure_ascii=False))
    else:
        print("\n\n".join(render_text(*r, color) for r in reports))
    return 1 if errors and not reports else 0
