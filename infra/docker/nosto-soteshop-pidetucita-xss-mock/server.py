#!/usr/bin/env python3
"""Reflected XSS pages of SOTESHOP (CVE-2025-40701), Azon Dominator (CVE-2025-40725), Nosto (CVE-2025-40726),
Phoenix Site CMS (CVE-2025-40727) and PideTuCita (CVE-2025-40986), built from the INCIBE advisories.
XSS_PRODUCT picks the product. XSS_MODE: vuln, patched (HTML-encodes), other (echoes but is another product)
or inert (echoes only inside a script, a comment, the title and a text area)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("XSS_PRODUCT", "soteshop")
MODE = os.environ.get("XSS_MODE", "patched")

# product: (reflecting paths, query parameter or None for the rest of the path, marker on its pages)
PAGES = {
    "soteshop": (("/adsTracker/checkAds",), "id", "<p>SOTESHOP</p>"),
    "azon": (("/search",), "q", '<form action="save_lists.php"></form>'),
    "nosto": (("/pages/search-results-page",), "q", '<script src="//connect.nosto.com/include/shopify-1"></script>'),
    "phoenix": (("/search",), "s", '<a href="https://phoenixsite.nl/">CMS</a>'),
    # The advisory writes indes.php; only that name answers here so that the second request is exercised.
    "pidetucita": (("/cookies/indes.php/",), None, "<p>PideTuCita</p>"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        paths, param, marker = PAGES[PRODUCT]
        if MODE == "other":
            marker = "<p>Another site</p>"
        if url.path == "/":
            return self._send(200, f"<html><body>{marker}</body></html>")
        for path in paths:
            if param is None and url.path.startswith(path):
                value = unquote(url.path[len(path):])
            elif url.path == path:
                value = parse_qs(url.query).get(param, [""])[0]
            else:
                continue
            if MODE == "patched":
                value = html.escape(value)
            if MODE == "inert":
                return self._send(200, f"<html><head><title>{value}</title><script>var q = '{value}';</script></head>"
                                  f"<body><!-- {value} --><textarea>{value}</textarea>{marker}</body></html>")
            return self._send(200, f'<html><body>{marker}<input name="q" value="{value}"></body></html>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
