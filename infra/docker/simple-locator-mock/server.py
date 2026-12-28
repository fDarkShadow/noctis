#!/usr/bin/env python3
"""WordPress + Simple Locator mock (CVE-2025-22513).

SL_MODE: vuln (raw quote in data-longitude), escaped (readme 2.0.4, value escaped), empty (no published location:
the value is never printed), patched (hypothetical 2.0.5, escaped), other (another plugin's readme).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SL_MODE", "patched")
VERSION = "2.0.5" if MODE == "patched" else "2.0.4"
NAME = "Some Other Plugin" if MODE == "other" else "Simple Locator"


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
        q = parse_qs(url.query, keep_blank_values=True)
        if url.path == "/wp-content/plugins/simple-locator/readme.txt":
            self._send(200, f"=== {NAME} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n", "text/plain")
        elif url.path == "/" and q.get("rest_route") == ["/wp/v2/pages"]:
            self._send(200, '[{"id":7}]', "application/json")
        elif url.path == "/" and q.get("page_id") == ["7"] and "simple_locator_results" in q and q.get("results_page") == ["7"]:
            # A real site would record the search without back=1, and only reads the GET values with method=get.
            if q.get("back") != ["1"] or q.get("method") != ["get"] or q.get("latitude") != [""]:
                self._send(500, "search recorded")
                return
            if MODE == "empty":
                self._send(200, '<div data-simple-locator-results-wrapper class="wpsl-results-no-results">No locations were found.</div>')
                return
            # WordPress adds slashes to request values; the slash does not protect an HTML attribute.
            value = q.get("longitude", [""])[0]
            value = value.replace('"', '\\"') if MODE == "vuln" else html.escape(value, quote=True)
            self._send(200, '<div data-simple-locator-results-wrapper class="wpsl-results non-ajax">'
                            f'<div data-simple-locator-map-non-ajax data-latitude="" data-longitude="{value}"></div></div>')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
