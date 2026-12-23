#!/usr/bin/env python3
"""WordPress site for the version tests of Qode Tours, Spider Analyser, WordPress
File Upload, Type Hub and Facebook for WooCommerce. WPL121_MODE: vuln, patched or
other (a WordPress site without any of these plugins)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WPL121_MODE", "patched")
VULN = MODE == "vuln"
# Front page without plugin assets: exercises the Type Hub readme.txt fallback.
NO_ASSET = os.environ.get("WPL121_NO_ASSET") == "1"


def readme(title, stable, changelog):
    return f"=== {title} ===\nStable tag: {stable}\n\n== Description ==\nMock.\n\n== Changelog ==\n\n= {changelog} =\n* Release.\n"


# The fixed releases of WordPress File Upload and Facebook for WooCommerce ship a
# Stable tag one release behind: only the changelog heading shows the fix.
READMES = {
    "typehub": readme("Type Hub", "2.0.6" if VULN else "2.0.7", "2.0.6" if VULN else "2.0.7"),
    "spider-analyser": readme("Spider Analyser - WordPress", "2.1.3" if VULN else "2.1.4", "2.1.3" if VULN else "2.1.4"),
    "wp-file-upload": readme("Iptanus File Upload", "5.1.7", "5.1.7" if VULN else "5.1.8"),
    "facebook-for-woocommerce": readme("Meta for WooCommerce", "3.7.4" if VULN else "3.7.5",
                                       "3.7.5 - 2026-07-14" if VULN else "3.7.6 - 2026-07-23"),
}


def home():
    head = '<meta name="generator" content="WordPress 6.8.2">'
    cls = "home blog"
    if MODE != "other":
        tours = "3.1.3.1" if VULN else "3.1.3.5"
        hub = "2.0.6" if VULN else "2.0.7"
        cls += f" bridge-core-3.0 qode-tours-{tours} qode-theme-ver-30.0"
        if not NO_ASSET:
            head += (f"<link rel='stylesheet' id='typehub-css' href='/wp-content/plugins/typehub/public/css/"
                     f"typehub-public.css?ver={hub}' media='all' />")
    return f'<!DOCTYPE html><html><head>{head}</head><body class="{cls}">Mock site</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            return self._send(200, home(), "text/html; charset=UTF-8")
        parts = path.split("/")
        if len(parts) == 5 and parts[1:3] == ["wp-content", "plugins"] and parts[4] == "readme.txt":
            if MODE == "other":
                return self._send(200, readme("Hello Dolly", "1.7.2", "1.7.2"))
            if parts[3] in READMES:
                return self._send(200, READMES[parts[3]])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
