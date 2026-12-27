#!/usr/bin/env python3
"""Lot 5257 mock. LOT_PRODUCT: mla, ue, su (plugin readme) or mynet. MOCK_MODE: vuln, patched, other,
trunk (su: old release whose Stable tag is "trunk")."""
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "mla")
MODE = os.environ.get("MOCK_MODE") or os.environ.get("LOT_MODE", "patched")

# slug, readme name, vulnerable release, fixed release
PLUGINS = {
    "mla": ("media-library-assistant", "Media Library Assistant", "3.15", "3.16"),
    "ue": ("unlimited-elements-for-elementor", "Unlimited Elements For Elementor", "1.5.102", "1.5.103"),
    "su": ("shortcodes-ultimate", "WP Shortcodes Plugin \u2014 Shortcodes Ultimate", "7.1.1", "7.1.2"),
}


def readme():
    _, name, old, new = PLUGINS[PRODUCT]
    if MODE == "other":
        name = "Some Other Plugin"
    version = new if MODE == "patched" else old
    if PRODUCT == "ue":
        # The real 1.5.102 readme still lists 1.5.101 first, and its Stable tag is not maintained.
        top = "1.5.103" if MODE == "patched" else "1.5.101"
        return "=== %s ===\r\nStable tag: 1.0\r\n\r\n== Changelog ==\r\n\r\n\r\nversion %s: 2024-04-03\r\n\r\n* Fix\r\n" % (name, top)
    if MODE == "trunk":
        return "=== %s ===\nStable tag: trunk\n\n== Changelog ==\n\n= 5.0.0 =\n* Fix\n\n= 4.10.2 =\n* Fix\n" % name
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Fix\n" % (name, version, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT == "mynet":
            value = parse_qs(url.query).get("ficheiro", [""])[0]
            if MODE == "other":
                # Echoes every query on any path.
                return self._send(200, "<html>" + value + "</html>", "text/html")
            if url.path == "/MyNetJSON.asp":
                if MODE == "patched":
                    value = html.escape(value)
                return self._send(200, '{"ficheiro":"' + value + '"}', "text/html")
        elif url.path == "/wp-content/plugins/%s/readme.txt" % PLUGINS[PRODUCT][0]:
            return self._send(200, readme())
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
