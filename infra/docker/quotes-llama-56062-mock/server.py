#!/usr/bin/env python3
"""Mock of a WordPress site with Quotes llama (CVE-2026-56062).
Modes: vuln (3.1.5), patched (3.1.6), subdir (vuln under /blog), noform (no page shows
quotes), hidden (under /blog, readme blocked), other (another site, any search echoes nothing)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("QL56062_MODE", "patched")
PREFIX = "/blog" if MODE in ("subdir", "hidden") else ""
VERSION = "3.1.6" if MODE == "patched" else "3.1.5"
NONCE = "4a9db7fd16"
EMPTY = '<div class="error qlmsg"><p>Search returned nothing,</p></div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            self._send(200 if path == "/" else 404, "<html><body>Welcome</body></html>")
        elif path == PREFIX + "/wp-content/plugins/quotes-llama/readme.txt" and MODE != "hidden":
            self._send(200, f"=== Quotes llama ===\nContributors: mock\nStable tag: {VERSION}\n", "text/plain")
        elif path in (PREFIX + "/", "/"):
            self._send(200, f"<html><body><a href='{PREFIX}/quotes/'>Quotes</a></body></html>")
        elif path == PREFIX + "/quotes/" and MODE != "noform":
            ajax = f"http:\\/\\/{self.headers.get('Host')}{PREFIX}/wp-admin/admin-ajax.php".replace("/wp-admin/", "\\/wp-admin\\/")
            ajax = ajax.replace("/blog", "\\/blog")
            self._send(200, '<html><body><script>var quotesllamaOption = {"ajaxurl":"' + ajax + '"};</script>'
                            '<a class="quotes-llama-page-link" title-name="" first="A" '
                            f'last="B" nonce="{NONCE}" href="#A B">B</a></body></html>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        value = lambda k: form.get(k, [""])[0]
        if MODE == "other" or urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif value("action") != "select_search_page" or value("nonce") != NONCE:
            self._send(200, "")
        elif MODE != "patched" and value("sc").startswith("1=0 UNION SELECT CONCAT(0x6e6f63746973,1337*3),") and value("sc").endswith("#"):
            self._send(200, "<div class='quotes-llama-page-quote-more'> noctis4011 </div>")
        else:
            self._send(200, EMPTY)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
