#!/usr/bin/env python3
"""WordPress mock: Product Shortlist (CVE-2026-16950), JetEngine (CVE-2026-66613), Maps Marker Pro (CVE-2026-73183),
NGG Smart Image Search (CVE-2026-73185), Resido (CVE-2026-73387).

LOT141_MODE: vuln | patched | versiononly (vulnerable versions, no nonce and no search form)
| noreadme (no readme or style.css: versions only in asset URLs, search form on a linked page)
| stale (fixed readmes, cached asset URL of an old release) | catchall (the same page answers every request).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT141_MODE", "patched")
VULNERABLE = MODE in ("vuln", "versiononly", "noreadme")
DEEP = MODE == "noreadme"
NONCE = "0a1b2c3d4e"


def readme(title, version):
    return "\ufeff=== %s ===\nContributors: noctis\nStable tag: %s\n" % (title, version)


def search_form(action):
    return ('<form action="%s" method="post" class="hr-searchform-box" >\n'
            '<input type="hidden" name="hr_SIS_source" value="shortcode" >\n'
            '<input type="hidden" name="hr_SIS_search_settings" value="{}" >\n'
            '<input type="text" name="hr_SIS_search_text" />\n</form>') % action


def home():
    jet = "3.8.14" if VULNERABLE else "3.8.14.1"
    maps = "4.32" if VULNERABLE or MODE == "stale" else "4.32.1"
    out = [
        "<html><head>",
        "<link rel='stylesheet' href='/wp-content/plugins/jet-engine/assets/css/frontend.css?ver=%s' />" % jet,
        "<link rel='stylesheet' href='/wp-content/plugins/maps-marker-pro/css/mapsmarkerpro.css?ver=%s' />" % maps,
        "</head><body>",
    ]
    if MODE != "versiononly":
        out.append('<script>var global = {"ced_ps_nonce":"%s"};</script>' % NONCE)
        out.append('<a href="/gallery/">Gallery</a>' if DEEP else search_form("http://wp.example/search-images"))
    out.append("</body></html>")
    return "\n".join(out)


def arithmetic(condition):
    m = re.fullmatch(r"(\d+)\*(\d+)=(\d+)", condition)
    return bool(m) and int(m[1]) * int(m[2]) == int(m[3])


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        files = {
            "/wp-content/plugins/product-shortlist/readme.txt": readme("Product Shortlist", "1.0.4" if VULNERABLE else "1.0.5"),
            "/wp-content/plugins/ngg-smart-image-search/README.txt": readme("NGG Smart Image Search", "3.4.3" if VULNERABLE else "4.0.0"),
            "/wp-content/plugins/maps-marker-pro/readme.txt": readme("Maps Marker Pro", "4.32" if VULNERABLE else "4.32.1"),
            "/wp-content/themes/resido/style.css": "/*\nTheme Name: Resido\nAuthor: SmartDataSoft\nVersion: %s\n*/\n"
            % ("1.5" if VULNERABLE else "1.6"),
        }
        if MODE == "catchall":
            return self._send(200, home() + '<img src="/thumbs/a.png" />[]')
        if DEEP and path == "/gallery/":
            return self._send(200, "<html><body>%s</body></html>" % search_form("/search-images"))
        if path in files and not DEEP:
            return self._send(200, files[path], "text/plain")
        if path == "/":
            return self._send(200, home())
        self._send(404, "Not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        if MODE == "catchall":
            return self._send(200, home() + '<img src="/thumbs/a.png" />[]')
        if path == "/wp-admin/admin-ajax.php" and form.get("action") == "get_shortlisted_products":
            if form.get("security_check") != NONCE:
                return self._send(403, "-1")
            user = form.get("user_id", "")
            m = re.fullmatch(r"0 UNION SELECT 1,2,3,4,0x5B5D,6 FROM DUAL WHERE (.+)", user)
            return self._send(200, "[]" if VULNERABLE and m and arithmetic(m[1]) else "no shortlisted products")
        if path == "/search-images" and form.get("hr_SIS_source") == "shortcode":
            settings = form.get("hr_SIS_search_settings", "").replace("_#_", '"')
            m = re.search(r'"search_galleries":"0\)\)/\*\*/OR/\*\*/\(\(([^"]+)"', settings)
            found = VULNERABLE and m and arithmetic(m[1])
            image = '<img class="hr_at_image" src="/wp-content/gallery/g1/thumbs/thumbs-sunset.png" />' if found else ""
            return self._send(200, "<html><body>%d image(s) found%s</body></html>" % (bool(found), image))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
