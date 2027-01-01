#!/usr/bin/env python3
"""WordPress with Zip Attachments: readme.txt and download.php (CVE-2025-11692).

ZA_MODE: vuln (mod_php style reply, empty body), errors (PHP warnings printed before the headers),
refused (download.php blocked, readme
still 1.6), patched (download.php refuses anonymous requests, readme announces a later release), echo (a server
that only repeats the request address: must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ZA_MODE", "patched")
BASE = os.environ.get("ZA_BASE", "")
PLUGIN = BASE + "/wp-content/plugins/zip-attachments/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers):
        body = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        if not any(name == "Content-Length" for name, _ in headers):
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        plain = [("Content-Type", "text/plain")]
        if MODE == "echo":
            self._send(200, "You asked for " + self.path, plain)
        elif url.path == PLUGIN + "readme.txt":
            version = "1.7" if MODE == "patched" else "1.6"
            self._send(200, f"=== Zip Attachments ===\nStable tag: {version}\n", plain)
        elif url.path == PLUGIN + "download.php" and MODE in ("vuln", "errors"):
            pretty = query.get("za_pretty_filename", [""])[0]
            real = query.get("za_real_filename", [""])[0]
            if MODE == "vuln":
                self._send(200, "", [
                    ("Content-Type", "application/zip"),
                    ("Content-Length", "0"),
                    ("Content-Disposition", f'attachment; filename="{pretty}.zip"'),
                ])
            else:
                warning = (
                    "<br />\n<b>Warning</b>:  filesize(): stat failed for "
                    f"/var/www/html/wp-content/uploads/2026/12/{real} in <b>download.php</b><br />\n"
                )
                self._send(200, warning, [("Content-Type", "text/html")])
        elif url.path == PLUGIN + "download.php":
            self._send(403, "Forbidden", plain)
        else:
            self._send(404, "Not found", plain)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
