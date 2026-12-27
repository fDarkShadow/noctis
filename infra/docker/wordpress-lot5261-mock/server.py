#!/usr/bin/env python3
"""WordPress mock for lot 5261: MOCK_PRODUCT tainacan | tagdiv | pet, MOCK_MODE vuln | patched | other | escaped | noarchive."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "tainacan")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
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
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        {"tainacan": self.tainacan, "tagdiv": self.tagdiv, "pet": self.pet}[PRODUCT](path, url.query)

    def tainacan(self, path, query):
        theme = "other-theme" if MODE == "other" else "tainacan-interface"
        css = f"/wp-content/themes/{theme}/style.css"
        if path == css:
            name = "Other Theme" if MODE == "other" else "Tainacan Interface"
            version = {"patched": "2.7.3", "escaped": "2.7.2"}.get(MODE, "2.7.1")
            return self._send(200, f"/*\nTheme Name: {name}\nVersion: {version}\n*/\n", "text/css")
        if path != "/" or MODE == "noarchive":
            return self._send(404, "Not found")
        address = unquote(query)
        if MODE in ("patched", "escaped"):
            # esc_url drops quotes and angle brackets and writes & as &#038;
            address = address.translate(str.maketrans("", "", '"<>')).replace("&", "&#038;")
        amp = "&#038;" if MODE in ("patched", "escaped") else "&"
        self._send(200, f"""<html><head><link rel="stylesheet" href="{PREFIX}{css}"></head><body>
<a class="dropdown-item" href="/?{address}{amp}orderby=date">Creation date</a></body></html>""")

    def tagdiv(self, path, query):
        plugin = "other-composer" if MODE == "other" else "td-composer"
        if path == "/":
            return self._send(200, f"""<html><head><script src="{PREFIX}/wp-content/plugins/{plugin}/legacy/a.js"></script></head></html>""")
        if path == "/wp-content/themes/Newspaper/style.css":
            version = "12.6.6" if MODE == "patched" else "12.6.5"
            return self._send(200, f"/*\nTheme Name: Newspaper\nTheme URI: https://tagdiv.com\nVersion: {version}\n*/\n", "text/css")
        self._send(404, "Not found")

    def pet(self, path, query):
        if path != "/wp-content/plugins/pet-manager/readme.txt":
            return self._send(404, "Not found")
        name = "Other Plugin" if MODE == "other" else "Pet Manager"
        # as published: 1.5 keeps "Stable tag: 1.4" and only its changelog names it
        newest = "= 1.5 =\n" if MODE == "patched" else ""
        self._send(200, f"=== {name} ===\nStable tag: 1.4\n\n== Changelog ==\n{newest}= 1.4 =\n= 1.3 =\n", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
