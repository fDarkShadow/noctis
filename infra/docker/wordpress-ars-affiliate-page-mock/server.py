#!/usr/bin/env python3
"""ARS Affiliate Page Plugin mock (CVE-2024-12098).

vuln: the page holding the shortcode prints utm_keyword into a link href as sent (with WordPress's
added backslashes). patched: the value is percent-encoded, as the current release does.
ARS_PAGE     path of the shortcode page (default /donate-my-car/; "" = no page uses the shortcode)
ARS_AMP      separator printed before utm_keyword (default &#038;)
ARS_HANDLER  "other" = another site; "echo" = every page repeats the raw value but is not the plugin
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from mocklib import serve

VULN = os.environ.get("ARS_MODE", "patched") == "vuln"
PAGE = os.environ.get("ARS_PAGE", "/donate-my-car/")
HANDLER = os.environ.get("ARS_HANDLER", "")
# block themes texturize the whole page, so the separator comes out as &#038; there
AMP = os.environ.get("ARS_AMP", "&#038;")
ASSETS = "/wp-content/plugins/ars-affiliate-page"
README = "=== ARS Affiliate Page Plugin ===\nRequires at least: 3.5.1\nStable tag: {}\n"


def slashed(value):
    """WordPress adds backslashes to request values."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        keyword = parse_qs(url.query).get("utm_keyword", [""])[0]
        if HANDLER == "echo":
            return self._send(200, f'<html><body><a href="/x?&utm_keyword={keyword}">x</a></body></html>')
        if HANDLER == "other":
            return self._send(200 if url.path == "/" else 404, "<html><body>Another site</body></html>")
        if url.path == ASSETS + "/readme.txt":
            return self._send(200, README.format("2.0.2" if VULN else "2.0.6"), "text/plain")
        page = urlsplit(PAGE)
        query = parse_qs(url.query)
        if PAGE and url.path == page.path and all(query.get(k) == v for k, v in parse_qs(page.query).items()):
            value = slashed(keyword) if VULN else quote(keyword, safe="")
            arg = AMP + "utm_keyword=" + value if keyword else ""
            return self._send(200, (
                '<html><body><h1 class="ars-donate-partners">DONATE A CAR</h1>'
                f'<a href="https://example.invalid/?utm_source=x&utm_campaign=brisco{arg}" target="_blank">'
                f'<img src="{ASSETS}/images/ACS-Tile.png"></a></body></html>'))
        if url.path == "/":
            link = f'<a href="{PAGE}">Donate</a>' if PAGE else ""
            return self._send(200, f"<html><body><h1>Home</h1>{link}</body></html>")
        return self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
