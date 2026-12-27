#!/usr/bin/env python3
"""Tainacan public taxonomy page (CVE-2024-9221): the sorting menus carry the page address.

TAINACAN_MODE=vuln prints parameter names raw, anything else drops the characters esc_url() removes.
TAINACAN_PREFIX moves WordPress under a subdirectory, TAINACAN_VERSION sets the readme release,
TAINACAN_TAXONOMY=0 leaves the site without a published taxonomy.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("TAINACAN_MODE", "patched") == "vuln"
PREFIX = os.environ.get("TAINACAN_PREFIX", "")
VERSION = os.environ.get("TAINACAN_VERSION", "0.21.10" if VULN else "0.21.11")
TAXONOMY = os.environ.get("TAINACAN_TAXONOMY", "1") == "1"

README = f"=== Tainacan ===\nContributors: noctis\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path, query = url.path[len(PREFIX):], url.query
        if path == "/wp-content/plugins/tainacan/readme.txt":
            return self._send(200, README, "text/plain")
        if not TAXONOMY:
            return self._send(404, "Not found")
        if path == "/" and query.startswith("rest_route=/tainacan/v2/taxonomies"):
            body = json.dumps([{"status": "publish", "id": 5, "name": "Colours", "slug": "colours", "allow_insert": "yes"}])
            return self._send(200, body, "application/json")
        if path == "/" and query.startswith("p=5&"):
            target = f"{PREFIX}/taxonomies/colours/?{query[4:]}"
            return self._send(301, "", headers=[("Location", target)])
        if path == "/taxonomies/colours/":
            return self._send(200, self._page(query))
        return self._send(404, "Not found")

    def _page(self, query):
        pairs = []
        for part in filter(None, query.split("&")):
            name, _, value = part.partition("=")
            name = unquote(name)
            if not VULN:
                name = "".join(c for c in name if c not in '"<>')
            pairs.append(f"{name}={value}")
        address = f"{PREFIX}/taxonomies/colours/?" + "".join(p + "&#038;" for p in pairs)
        return (
            "<!DOCTYPE html><html><body>"
            '<form id="tainacan-taxonomy-sorting-field"><select id="tainacan-taxonomy-order-select" name="order">'
            f'<option value="{address}order=ASC" selected>Ascending</option>'
            f'<option value="{address}order=DESC" >Descending</option>'
            "</select></form></body></html>"
        )


if __name__ == "__main__":
    serve(Handler, HTTPServer)
