#!/usr/bin/env python3
"""WordPress + Shipmozo Courier Tracking (webparex) mock, CVE-2025-27293.

SHIPMOZO_MODE: vuln (1.0, pretty permalinks) | patched (1.1, field escaped) | plain (vuln, REST only
through ?rest_route=) | version_only (vuln readme, no page carries the form) | catchall (every
request answers the readme and nothing reflects the marker as an attribute).
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SHIPMOZO_MODE", "patched")
VERSION = "1.1" if MODE == "patched" else "1.0"
README = (
    "=== Shipmozo Courier Tracking ===\nContributors: Shipmozo\nStable tag: " + VERSION +
    "\n\n== Changelog ==\n\n= " + VERSION + " =\n* Changes.\n"
)


def slashed(value):
    # WordPress adds slashes to $_POST, sanitize_text_field strips tags but keeps quotes.
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def form(value):
    return (
        '<div><form action="" method="post"><label for="fname">Tracking Number</label>\n'
        '<input type="number" id="awb_number" name="tracking_number" value="' + value +
        '" placeholder="Tracking Number" required>\n'
        '<input type="submit" value="Track" name="submit"></form></div>\n'
    )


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

    def _is_form_page(self):
        url = urlsplit(self.path)
        if MODE == "plain":
            return url.path == "/" and url.query == "page_id=5"
        return MODE != "version_only" and url.path == "/parcel-status/" and not url.query

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall" or url.path == "/wp-content/plugins/webparex/readme.txt":
            return self._send(200, README, "text/plain")
        pretty = url.path == "/wp-json/wp/v2/pages" and MODE != "plain"
        plain = url.path == "/" and query.get("rest_route") == ["/wp/v2/pages"]
        if (pretty or plain) and query.get("search") == ["webparex"]:
            host = self.headers.get("Host", "localhost")
            if MODE == "version_only":
                return self._send(200, "[]", "application/json")
            path = "/?page_id=5" if MODE == "plain" else "/parcel-status/"
            link = json.dumps([{"link": "http://" + host + path}], separators=(",", ":")).replace("/", "\\/")
            # The shortcode includes its template, which prints ahead of the JSON.
            return self._send(200, form("") + link, "application/json")
        # Without pretty permalinks WordPress serves the front page for /wp-json/ paths.
        if MODE == "plain" and url.path.startswith("/wp-json/"):
            return self._send(200, "<html><body>Just another WordPress site</body></html>")
        if self._is_form_page():
            return self._send(200, "<html><body>" + form("") + "</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE == "catchall" or not self._is_form_page():
            return self.do_GET()
        value = data.get("tracking_number", [""])[0]
        value = html.escape(value) if MODE == "patched" else slashed(value)
        self._send(200, "<html><body>" + form(value) + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
