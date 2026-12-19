"""Technology fingerprints.

Each signature matches on one source of evidence (a header value, a cookie
name, a regex over the HTML body, or a script URL). A signature may capture a
version via a named group ``ver`` in its pattern.

Keeping these as plain data makes them easy to review and extend, and keeps the
matching engine (:mod:`webstack.detect`) tiny.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Signature:
    tech: str
    category: str
    where: str          # header | cookie | body | script | generator | header-name
    pattern: str        # regex (IGNORECASE); may contain a (?P<ver>...) group
    key: str = ""       # header/cookie name when where is header/cookie
    cpe: str = ""       # CPE vendor:product prefix, used to query the NVD
    implies: tuple = field(default_factory=tuple)


# NOTE: fingerprints are heuristics. A banner can be absent, faked or proxied,
# so a "not detected" result never proves a technology is missing.
SIGNATURES: tuple[Signature, ...] = (
    # ---- Web servers -----------------------------------------------------
    Signature("nginx", "server", "header", r"nginx(?:/(?P<ver>[\d.]+))?", "Server", "f5:nginx"),
    Signature("Apache httpd", "server", "header", r"Apache(?:/(?P<ver>[\d.]+))?", "Server", "apache:http_server"),
    Signature("Microsoft IIS", "server", "header", r"Microsoft-IIS(?:/(?P<ver>[\d.]+))?", "Server", "microsoft:internet_information_services"),
    Signature("LiteSpeed", "server", "header", r"LiteSpeed", "Server", "litespeed_technologies:litespeed_web_server"),
    Signature("Caddy", "server", "header", r"Caddy", "Server", ""),
    Signature("Envoy", "server", "header", r"envoy", "Server", ""),
    # ---- Languages / frameworks -----------------------------------------
    Signature("PHP", "language", "header", r"PHP(?:/(?P<ver>[\d.]+))?", "X-Powered-By", "php:php"),
    Signature("PHP", "language", "header", r"=(?P<ver>[\d.]+)", "X-Powered-By-PHP", "php:php"),
    Signature("ASP.NET", "framework", "header", r"ASP\.NET", "X-Powered-By", "microsoft:.net_framework"),
    Signature("ASP.NET", "framework", "header", r"(?P<ver>[\d.]+)", "X-AspNet-Version", "microsoft:.net_framework"),
    Signature("Express", "framework", "header", r"Express", "X-Powered-By", "openjsf:express"),
    Signature("Django", "framework", "cookie", r".", "csrftoken", "djangoproject:django"),
    Signature("Laravel", "framework", "cookie", r".", "laravel_session", "laravel:laravel"),
    Signature("Ruby on Rails", "framework", "cookie", r".", "_rails_session", "rubyonrails:rails"),
    Signature("Flask", "framework", "cookie", r"^eyJ", "session", ""),
    Signature("Spring Boot", "framework", "body", r"Whitelabel Error Page", "", "vmware:spring_framework"),
    # ---- JS frameworks ---------------------------------------------------
    Signature("Next.js", "js-framework", "header", r"Next\.js", "X-Powered-By", "vercel:next.js"),
    Signature("Next.js", "js-framework", "body", r'id="__next"', "", "vercel:next.js"),
    Signature("Next.js", "js-framework", "script", r"/_next/static/", "", "vercel:next.js"),
    Signature("Nuxt.js", "js-framework", "body", r'id="__nuxt"', "", ""),
    Signature("React", "js-library", "body", r'data-reactroot|id="root"></div>', "", "facebook:react"),
    Signature("Vue.js", "js-library", "body", r'data-v-[0-9a-f]{8}|id="app"', "", ""),
    Signature("AngularJS", "js-framework", "body", r"ng-(?:app|controller|version)", "", "google:angular"),
    Signature("jQuery", "js-library", "script", r"jquery(?:[-.](?P<ver>[\d.]+))?(?:\.min)?\.js", "", "jquery:jquery"),
    Signature("Bootstrap", "ui", "script", r"bootstrap(?:[-.](?P<ver>[\d.]+))?(?:\.min)?\.(?:js|css)", "", "getbootstrap:bootstrap"),
    # ---- CMS -------------------------------------------------------------
    Signature("WordPress", "cms", "generator", r"WordPress(?:\s+(?P<ver>[\d.]+))?", "", "wordpress:wordpress"),
    Signature("WordPress", "cms", "script", r"/wp-(?:content|includes)/", "", "wordpress:wordpress"),
    Signature("Drupal", "cms", "generator", r"Drupal(?:\s+(?P<ver>[\d.]+))?", "", "drupal:drupal"),
    Signature("Drupal", "cms", "header", r"(?P<ver>\d+)", "X-Drupal-Cache", "drupal:drupal"),
    Signature("Joomla", "cms", "generator", r"Joomla!?(?:\s+(?P<ver>[\d.]+))?", "", "joomla:joomla"),
    Signature("Ghost", "cms", "generator", r"Ghost(?:\s+(?P<ver>[\d.]+))?", "", "ghost:ghost"),
    Signature("Magento", "e-commerce", "cookie", r".", "X-Magento-Vary", "magento:magento"),
    Signature("Shopify", "e-commerce", "header", r"\.myshopify\.com", "X-ShopId", ""),
    Signature("Shopify", "e-commerce", "header", r"cloudflare", "X-Sorting-Hat-PodId", ""),
    # ---- CDN / proxy / WAF ----------------------------------------------
    Signature("Cloudflare", "cdn", "header", r"cloudflare", "Server", ""),
    Signature("Cloudflare", "cdn", "header", r".", "CF-RAY", ""),
    Signature("Amazon CloudFront", "cdn", "header", r"CloudFront", "Via", ""),
    Signature("Fastly", "cdn", "header", r"Fastly", "X-Served-By", ""),
    Signature("Akamai", "cdn", "header", r"AkamaiGHost", "Server", ""),
    Signature("Vercel", "hosting", "header", r"Vercel", "Server", ""),
    Signature("Vercel", "hosting", "header", r".", "X-Vercel-Id", ""),
    Signature("Netlify", "hosting", "header", r"Netlify", "Server", ""),
    Signature("GitHub Pages", "hosting", "header", r"GitHub\.com", "Server", ""),
    # ---- Analytics -------------------------------------------------------
    Signature("Google Analytics", "analytics", "body", r"gtag\('config'|google-analytics\.com/analytics", "", ""),
    Signature("Google Tag Manager", "analytics", "script", r"googletagmanager\.com/gtm", "", ""),
)
