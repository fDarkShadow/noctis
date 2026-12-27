#!/usr/bin/env python3
"""Image Mapper mock of lot 5127 (CVE-2024-56016).

IM_MODE     vuln (0.2.5.3: marker_img_id returned as sent) or patched (returned HTML-escaped)
IM_PREFIX   directory WordPress lives under (default "")
IM_VARIANT  "" plugin active and readme served; "noreadme" readme blocked; "noajax" plugin installed
            but its action not registered; "echo" a catch-all echoing every raw request; "json" a
            catch-all answering the same JSON as application/json; "other" another product
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("IM_MODE", "patched") == "vuln"
PREFIX = os.environ.get("IM_PREFIX", "")
VARIANT = os.environ.get("IM_VARIANT", "")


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
        path = urlsplit(self.path).path
        readme = PREFIX + "/wp-content/plugins/image-mapper/readme.txt"
        if path == readme and VARIANT not in ("noreadme", "echo", "json", "other"):
            version = "0.2.5.3" if VULN else "0.2.5.4"
            return self._send(200, "=== Image Mapper ===\nStable tag: %s\n" % version, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if VARIANT == "echo":
            return self._send(200, "You sent " + raw)
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        marker = form.get("marker_img_id", "")
        if VARIANT != "json" and (self.path != PREFIX + "/wp-admin/admin-ajax.php" or VARIANT == "other"):
            return self._send(404, "Not found")
        if VARIANT == "noajax" or (VARIANT != "json" and form.get("action") != "room_details_position"):
            return self._send(400, "0")
        if not VULN and VARIANT != "json":
            marker = html.escape(marker)
        reply = json.dumps({"id": marker}, separators=(",", ":"))
        self._send(200, reply, "application/json" if VARIANT == "json" else "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
