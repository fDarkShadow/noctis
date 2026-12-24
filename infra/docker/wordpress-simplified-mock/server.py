#!/usr/bin/env python3
"""Simplified Plugin mock (CVE-2025-22654).

SIMP_MODE: vuln (1.0.6), patched (1.0.7, upload refused), other (another plugin's readme).
SIMP_CONFIGURED=1: an API key / token is set. SIMP_PHP=off: stored files are served as text.
No PHP is executed: a stored file that prints "NOCTIS".(a*b) answers with the result and is removed.
"""
import datetime
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SIMP_MODE", "patched")
VULN = MODE == "vuln"
CONFIGURED = os.environ.get("SIMP_CONFIGURED") == "1"
RUN_PHP = os.environ.get("SIMP_PHP", "on") != "off"
FILES = {}


def store(url):
    """file_get_contents(url) saved as basename(url): only the data:// wrapper is modelled."""
    if url.startswith("data://text/plain,"):
        now = datetime.datetime.now(datetime.timezone.utc)
        FILES["/wp-content/uploads/%04d/%02d/%s" % (now.year, now.month, url.rsplit("/", 1)[1])] = url.split(",", 1)[1]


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

    def _raw(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/simplified/readme.txt":
            title = "Another Plugin" if MODE == "other" else "Simplified Plugin"
            version = "1.0.7" if MODE == "patched" else "1.0.6"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);\?>', content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, "NOCTIS%d%s" % (int(code[1]) * int(code[2]), content[code.end():]))
        self._send(200, content, "text/plain")

    def do_POST(self):
        u = urlsplit(self.path)
        raw = self._raw()
        route = parse_qs(u.query).get("rest_route", [u.path.replace("/wp-json", "", 1)])[0]
        if route != "/simplified/v1/publish":
            return self._send(404, "Not found", "text/plain")
        if CONFIGURED or not VULN:
            return self._send(401, '{"code":"rest_forbidden"}', "application/json")
        try:
            store(json.loads(raw)["featured_image"])
        except (ValueError, KeyError):
            return self._send(400, '{"code":"rest_invalid_json"}', "application/json")
        self._send(200, '{"ID":7}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
