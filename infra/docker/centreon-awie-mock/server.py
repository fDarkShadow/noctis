#!/usr/bin/env python3
"""Centreon AWIE export download (CVE-2026-111104).

CENTREON_AWIE_MODE: vuln (the script answers without a session, attachment named after the posted path),
vuln_errors (same flaw with PHP display_errors on: warnings in the body, no download headers),
patched (JSON authentication error), static (every path answers the same attachment, whatever the request).
CENTREON_AWIE_PREFIX: install directory (default /centreon, "" for the web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CENTREON_AWIE_MODE", "patched")
PREFIX = os.environ.get("CENTREON_AWIE_PREFIX", "/centreon")
SCRIPT = PREFIX + "/modules/centreon-awie/core/submitExport.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _zip(self, name):
        self._send(200, "", "application/zip", [
            ("Content-Description", "File Transfer"),
            ("Content-Disposition", "attachment; filename=" + name + ".zip"),
        ])

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        path = form.get("pathFile", [""])[0]
        if MODE == "static":
            return self._zip("export")
        if self.path != SCRIPT:
            return self._send(404, "Not found", "text/plain")
        if MODE == "vuln":
            return self._zip(path.rsplit("/", 1)[-1])
        if MODE == "vuln_errors":
            return self._send(200, "<br />\n<b>Warning</b>:  filesize(): stat failed for /tmp/" + path
                              + ".zip in <b>/usr/share/centreon/www/modules/centreon-awie/class/ZipAndDownload.class.php</b>",
                              "text/html; charset=UTF-8")
        self._send(200, '{"error":"Authentication required"}', "text/html; charset=UTF-8")

    def do_GET(self):
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
