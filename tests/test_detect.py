import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from webstack.cli import main, to_json
from webstack.detect import Page, detect, extract_assets


def page(headers=None, body="", scripts=None, url="https://example.com", status=200):
    p = Page(url, status, list((headers or {}).items()), body)
    p.scripts = scripts if scripts is not None else extract_assets(body)
    return p


def techs(dets):
    return {d.tech: d for d in dets}


class HeaderDetectTest(unittest.TestCase):
    def test_nginx_version_from_server(self):
        d = techs(detect(page({"Server": "nginx/1.20.1"})))
        self.assertIn("nginx", d)
        self.assertEqual(d["nginx"].version, "1.20.1")
        self.assertEqual(d["nginx"].cpe, "f5:nginx")

    def test_php_version_from_powered_by(self):
        d = techs(detect(page({"X-Powered-By": "PHP/8.1.2"})))
        self.assertEqual(d["PHP"].version, "8.1.2")

    def test_header_without_version(self):
        d = techs(detect(page({"Server": "nginx"})))
        self.assertEqual(d["nginx"].version, "")

    def test_cloudflare_via_cf_ray(self):
        self.assertIn("Cloudflare", techs(detect(page({"CF-RAY": "abc-TXL"}))))


class CookieDetectTest(unittest.TestCase):
    def test_django_csrf_cookie(self):
        p = page({})
        p.headers.append(("Set-Cookie", "csrftoken=xyz; Path=/"))
        self.assertIn("Django", techs(detect(p)))

    def test_laravel_session_cookie(self):
        p = page({})
        p.headers.append(("Set-Cookie", "laravel_session=abc; HttpOnly"))
        self.assertIn("Laravel", techs(detect(p)))


class BodyDetectTest(unittest.TestCase):
    def test_wordpress_generator_version(self):
        body = '<meta name="generator" content="WordPress 6.4.2" />'
        self.assertEqual(techs(detect(page(body=body)))["WordPress"].version, "6.4.2")

    def test_nextjs_marker_and_script(self):
        body = '<div id="__next"></div><script src="/_next/static/chunks/main.js"></script>'
        d = techs(detect(page(body=body)))
        self.assertIn("Next.js", d)
        self.assertEqual(d["Next.js"].cpe, "vercel:next.js")

    def test_jquery_version_from_script(self):
        body = '<script src="https://cdn/jquery-3.6.0.min.js"></script>'
        self.assertEqual(techs(detect(page(body=body)))["jQuery"].version, "3.6.0")

    def test_extract_assets(self):
        body = '<script src="a.js"></script><link href="b.css">'
        self.assertEqual(extract_assets(body), ["a.js", "b.css"])

    def test_nothing_detected(self):
        self.assertEqual(detect(page(body="<html></html>")), [])


class JsonTest(unittest.TestCase):
    def test_to_json_shape(self):
        p = page({"Server": "nginx/1.20.1"})
        data = json.loads(to_json(p, detect(p), {}))
        self.assertEqual(data["technologies"][0]["technology"], "nginx")
        self.assertEqual(data["technologies"][0]["version"], "1.20.1")


class CliTest(unittest.TestCase):
    def test_cli_json_offline(self):
        p = page({"Server": "Apache/2.4.52", "X-Powered-By": "PHP/8.1.2"})
        out = io.StringIO()
        with mock.patch("webstack.cli.fetch", return_value=p), redirect_stdout(out):
            code = main(["example.com", "-f", "json"])
        data = json.loads(out.getvalue())
        self.assertEqual(code, 0)
        names = {t["technology"] for t in data[0]["technologies"]}
        self.assertEqual(names, {"Apache httpd", "PHP"})


if __name__ == "__main__":
    unittest.main()
