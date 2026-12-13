#!/usr/bin/env python3
"""AlienVault OSSIM ocsreports/tele_compress.php directory download mock.

The script zips the directory named by timestamp. A directory that exists (/etc/ossim/ only) yields a
zip attachment whose directory listing names ossim_setup.conf; other directories yield an empty page.

OSSIM_MODE
  vuln       GET <OSSIM_DIR>/ocsreports/tele_compress.php?timestamp=../../../../etc/ossim/ -> zip attachment.
  patched    the parameter is no longer used as a path: every request answers 403.
  honeypot   not this bug: every timestamp value returns the same zip attachment (the random-directory
             control must suppress the finding).
OSSIM_DIR    web root of the application, "" (default) or "/ossim".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OSSIM_MODE", "patched")
DIR = os.environ.get("OSSIM_DIR", "")
ZIP = b"PK\x03\x04\x14\x00\x00\x00\x00\x00ossim_setup.conf\x00PK\x01\x02ossim_setup.conf"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/ocsreports/tele_compress.php":
            return self._send(404, b"Not found")
        ts = parse_qs(u.query).get("timestamp", [""])[0]
        if MODE == "patched":
            return self._send(403, b"Forbidden")
        if MODE == "honeypot" or (MODE == "vuln" and ts.rstrip("/").endswith("etc/ossim")):
            return self._send(200, ZIP, [("Content-Type", "application/zip"),
                                         ("Content-Disposition", 'attachment; filename="ossim.zip"')])
        self._send(200, b"", [("Content-Type", "text/html")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
