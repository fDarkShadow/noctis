#!/usr/bin/env python3
"""WordPress fixtures for Accounting for WooCommerce (CVE-2025-30835), Ads by WPQuads (30855),
JS Help Desk (30880, 30882) and Tablesome Table Premium (30944). PRODUCT picks the fixture."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT2363_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
OTHER = os.environ.get("OTHER") == "1"            # not WordPress
NOREADME = os.environ.get("NOREADME") == "1"
NOUPLOADS = os.environ.get("NOUPLOADS") == "1"    # JS Help Desk: no attachment was ever saved
CATCHALL = os.environ.get("CATCHALL") == "1"      # every download answers a password file
LIBSONLY = os.environ.get("LIBSONLY") == "1"      # Tablesome: only bundled libraries carry ?ver=
FREE = os.environ.get("FREE") == "1"              # Tablesome: the free plugin, same old version
SUBDIR = os.environ.get("SUBDIR", "")             # WordPress lives under this path

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
PLACEHOLDERS = {"/wp-content/uploads/jssupportticketdata" + p for p in
                ("/index.html", "/attachmentdata/index.html", "/attachmentdata/ticket/index.html")}

READMES = {
    "accounting": ("accounting-for-woocommerce", "# Accounting for WooCommerce\n\nStable tag: {}    \n", "1.6.8", "1.6.9"),
    "wpquads": ("quick-adsense-reloaded", "=== Ads by WPQuads – Adsense Ads ===\nContributors: wpquads\nStable tag: {}\n",
                "2.0.87.1", "2.0.88"),
    "jshelpdesk": ("js-support-ticket", "=== JS Help Desk - The Ultimate Help Desk & Support Plugin ===\nStable tag: {}\n",
                   os.environ.get("VULN_VERSION", "2.9.2"), os.environ.get("FIXED_VERSION", "2.9.3")),
    "tablesome": ("tablesome-premium", "=== Tablesome Table - Contact Form DB ===\nStable tag: {}\n", "1.1.23", "1.1.25"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _home(self, slug, version):
        if PRODUCT != "tablesome":
            return "<html><body>A blog</body></html>"
        folder = "tablesome" if FREE else slug
        asset = "assets/vendor/swiper/swiper.min.js?ver=1.1.0" if LIBSONLY else \
            f"assets/bundles/workflow.bundle.js?ver={version}"
        return (f'<html><head><script src="{SUBDIR}/wp-content/plugins/{folder}/{asset}"></script></head>'
                "<body>A blog</body></html>")

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if OTHER or PRODUCT not in READMES:
            return self._send(200, "<html><body>Another site</body></html>") if path == "/" else self._send(404, "nf")
        if SUBDIR:
            if not path.startswith(SUBDIR + "/"):
                return self._send(404, "nf")
            path = path[len(SUBDIR):]
        slug, template, old, new = READMES[PRODUCT]
        version = old if VULN else new
        folder = "tablesome" if FREE and PRODUCT == "tablesome" else slug
        if path == f"/wp-content/plugins/{folder}/readme.txt":
            return self._send(404, "nf") if NOREADME else self._send(200, template.format(version), "text/plain")
        if PRODUCT == "jshelpdesk" and path in PLACEHOLDERS:
            return self._send(404, "nf") if NOUPLOADS else self._send(200, "")
        if path != "/":
            return self._send(404, "nf")
        query = parse_qs(url.query)
        if PRODUCT == "jshelpdesk" and query.get("task") == ["downloadbyname"]:
            name = query.get("name", [""])[0]
            found = CATCHALL or (VULN and name.endswith("../etc/passwd"))
            # 2.9.2 removes "..", so the file is not found: empty body, as PHP and Apache answer.
            return self._send(200, PASSWD if found else "", "application/octet-stream",
                              [("Content-Disposition", "attachment; filename=" + name.rsplit("/", 1)[-1])])
        return self._send(200, self._home(slug, version))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
