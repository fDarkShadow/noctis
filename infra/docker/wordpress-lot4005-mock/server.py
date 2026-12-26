#!/usr/bin/env python3
"""WordPress mock: InPost download handler, Woo Inquiry readme, LearnPress course list API."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT4005_MODE", "patched") == "vuln"
# "", "catchall", "nocourse", "plain", "other"
VARIANT = os.environ.get("LOT4005_VARIANT", "")
PREFIX = os.environ.get("LOT4005_PREFIX", "")

ECHO = re.compile(r"^ID,CONCAT\(0x6e6f637469732d,(\d+)\*1337\) AS post_title$")


def readme(title, stable):
    return (
        f"=== {title} ===\nContributors: noctis\nRequires at least: 4.6\nStable tag: {stable}\n"
        "License: GPLv2 or later\n\n== Description ==\n\nA WordPress plugin.\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _attachment(self):
        # Like the plugin for a missing file: filesize() fails and Content-Length goes out empty.
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", 'attachment; filename="stickers_1700000000.pdf"')
        self.send_header("Content-Length", "")
        self.end_headers()
        self.close_connection = True

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        # A server that hands every request the same PDF attachment.
        if VARIANT == "catchall":
            return self._attachment()
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]

        if path == "/" and "easypack_download" in query and "easypack_file" in query:
            if VULN:
                return self._attachment()
            return self._send(200, "<html><body>Home</body></html>")

        route = query.get("rest_route", [""])[0]
        if VARIANT != "plain" and path.startswith("/wp-json/"):
            route = path[len("/wp-json"):]
        if route == "/learnpress/v1/courses":
            if VARIANT in ("nocourse", "other"):
                return self._send(200, "[]", "application/json")
            name = "Course A"
            m = ECHO.match(query.get("c_only_fields", [""])[0])
            if VULN and m:
                name = f"noctis-{int(m.group(1)) * 1337}"
            return self._send(200, json.dumps([{"id": 7, "name": name}], separators=(",", ":")),
                              "application/json")

        if path == "/wp-content/plugins/learnpress/readme.txt":
            title = "Some Other Plugin" if VARIANT == "other" else "LearnPress - WordPress LMS Plugin"
            return self._send(200, readme(title, "4.2.7" if VULN else "4.2.7.1"), "text/plain")
        # Woo Inquiry has no fixed release: a safe site is one without the plugin.
        if path == "/wp-content/plugins/woo-inquiry/readme.txt" and VULN:
            title = "Woo Inquiry Extended" if VARIANT == "other" else "Woo Inquiry"
            return self._send(200, readme(title, "trunk"), "text/plain")

        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
