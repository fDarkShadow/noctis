#!/usr/bin/env python3
"""PropertyShift property filter mock (CVE-2024-51762).

vuln: areaMin / areaMax come back in value="..." with only WordPress's backslash before quotes. patched: escaped.
The form is past 32 KiB, as on a real block theme.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN = os.environ.get("PROPERTYSHIFT_MODE", "patched") == "vuln"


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
        css = '<link href="/wp-content/plugins/propertyshift/css/propertyshift.css?ver=1.0">'
        if url.path == "/wp-content/plugins/propertyshift/readme.txt":
            version = os.environ.get("PROPERTYSHIFT_VERSION") or ("1.0.0" if VULN else "1.0.1")
            return self._send(200, f"=== PropertyShift ===\nContributors: noctis\nStable tag: {version}\n", "text/plain")
        if url.path == "/":
            return self._send(200, f'<html><head>{css}</head><body><a href="/search-homes/">Search Homes</a></body></html>')
        if url.path == "/search-homes/":
            query = dict(parse_qsl(url.query))
            fields = ""
            for name in ("areaMin", "areaMax"):
                value = query.get(name, "")
                value = value.replace('"', '\\"') if VULN else html.escape(value.replace('"', '\\"'), quote=True)
                fields += f'<input type="number" name="{name}" class="area-filter" value="{value}" />'
            padding = "<style>" + "a{}" * 12000 + "</style>"
            return self._send(200, f'<html><head>{padding}{css}</head><body><form method="get">{fields}</form></body></html>')
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
