"""Fetch a page over HTTP(S). One ordinary GET request per URL."""

from __future__ import annotations

import gzip
import ssl
import urllib.error
import urllib.request
import zlib

from . import __version__
from .detect import Page, extract_assets

USER_AGENT = f"webstack/{__version__} (+https://github.com/DaLvEn-Al-Qahtani/webstack)"
MAX_BODY = 1_500_000  # only the start of the document is needed for fingerprinting


def _ssl_context() -> ssl.SSLContext:
    try:
        import truststore  # type: ignore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        return ssl.create_default_context()


def _decompress(raw: bytes, encoding: str) -> bytes:
    encoding = (encoding or "").lower()
    try:
        if encoding == "gzip":
            return gzip.decompress(raw)
        if encoding == "deflate":
            return zlib.decompress(raw)
    except (OSError, zlib.error):
        pass
    return raw


def normalize_url(target: str) -> str:
    return target if "://" in target else "https://" + target


def fetch(target: str, timeout: float = 15.0, insecure: bool = False) -> Page:
    url = normalize_url(target)
    context = _ssl_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(url, method="GET", headers={
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
    })
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as err:
        response = err  # error pages still carry fingerprintable headers
    with response:
        raw = response.read(MAX_BODY)
        body = _decompress(raw, response.headers.get("Content-Encoding", "")).decode(
            "utf-8", errors="replace")
        page = Page(response.geturl(), getattr(response, "status", None),
                    list(response.headers.items()), body)
    page.scripts = extract_assets(body)
    return page
