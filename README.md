# webstack

![tests](https://github.com/DaLvEn-Al-Qahtani/webstack/actions/workflows/tests.yml/badge.svg)

Fingerprint a website's **technology stack** — web server, language, framework, JS libraries, CMS, CDN — from a **single GET request**, and optionally flag **known-vulnerable versions** using the NVD.

> ⚠️ Only scan websites you own or are explicitly authorised to test. `webstack` sends one ordinary HTTP GET per URL (the same request a browser makes) and reads the response headers, cookies and HTML. It does **not** probe, fuzz or attack.

It pairs naturally with [cvetrack](https://github.com/DaLvEn-Al-Qahtani/cvetrack): `webstack` tells you *what versions you are running*, `cvetrack` tracks *what is being exploited*.

## What it detects

Web servers (nginx, Apache, IIS, LiteSpeed, Caddy), languages/frameworks (PHP, ASP.NET, Express, Django, Laravel, Rails, Spring), JS frameworks/libraries (Next.js, Nuxt, React, Vue, Angular, jQuery, Bootstrap), CMS & e-commerce (WordPress, Drupal, Joomla, Ghost, Magento, Shopify), and CDN/hosting (Cloudflare, CloudFront, Fastly, Akamai, Vercel, Netlify, GitHub Pages) — with version numbers wherever the site exposes them.

## Install

```bash
pip install git+https://github.com/DaLvEn-Al-Qahtani/webstack
pip install truststore   # optional, recommended on Windows (OS certificate store)
```

Python 3.10+, no required dependencies. Also runnable from a clone with `python -m webstack`.

## Usage

```bash
webstack example.com
webstack example.com --cve          # also look up known CVEs for detected versions
webstack a.com b.com -f json
```

```
https://example.com  [200]

  server       nginx 1.20.1
               - Server: nginx/1.20.1
               ! CVE-2022-41742 2022-10-19  HIGH 7.1  https://nvd.nist.gov/vuln/detail/CVE-2022-41742
               ! CVE-2022-41741 2022-10-19  HIGH 7.0  https://nvd.nist.gov/vuln/detail/CVE-2022-41741
  language     PHP 8.1.2
  cms          WordPress 6.4.2
  cdn          Cloudflare version unknown
```

### `--cve` accuracy

CVEs are matched by **product + detected version**, and every candidate from the NVD is re-checked against the CVE's own configured version ranges. CVEs that the NVD lists against *all* versions (an unbounded wildcard, common for very old entries) are **dropped**, because they cannot confirm your specific version is affected — this avoids the usual flood of false positives against current releases. Results are shown newest-first.

Fingerprinting is still a heuristic: a version banner can be hidden, faked or set by a proxy, and a CVE may already be patched by a distro backport. Treat the output as a lead to verify, not proof. Set `NVD_API_KEY` for faster lookups ([free key](https://nvd.nist.gov/developers/request-an-api-key)).

### Options

| Option | Description |
|---|---|
| `--cve` | Look up known CVEs for detected product versions |
| `-f text\|json` | Output format |
| `--timeout SECONDS` | Request timeout (default 15) |
| `-k, --insecure` | Skip TLS certificate verification |
| `--no-color` | Disable colours (also honours `NO_COLOR`) |

## Development

```bash
python -m unittest discover -s tests -v
```

Tests run fully offline.

---

## بالعربي

**webstack** تتعرّف على تقنيات الموقع وإصداراتها (سيرفر، لغة، إطار عمل، مكتبات JS، نظام إدارة محتوى، CDN) من **طلب GET واحد**، وتقدر تربطها بالثغرات المعروفة من NVD.

> ⚠️ استخدمها فقط على المواقع اللي تملكها أو مصرّح لك باختبارها. ترسل طلب GET عادي واحد لكل رابط — نفس طلب المتصفح — وما تسوي أي فحص هجومي.

**دقة `--cve`:** الثغرات تُطابَق حسب المنتج + الإصدار، وكل ثغرة تُراجَع مقابل نطاقات الإصدارات المتأثرة فعلاً. الثغرات القديمة اللي مسجّلة على "كل الإصدارات" بدون تحديد تُستبعد، عشان ما تطلع نتائج خاطئة على إصدار حديث. تظهر النتائج من الأحدث للأقدم. تبقى النتيجة دليل تتحقق منه، مو إثبات.

تكمّل [cvetrack](https://github.com/DaLvEn-Al-Qahtani/cvetrack): webstack تقول لك **وش تشغّل**، و cvetrack تتابع **وش يُستغل**.

```bash
python -m webstack example.com --cve
```

## License

MIT. Uses the NVD API but is not endorsed or certified by the NVD.
