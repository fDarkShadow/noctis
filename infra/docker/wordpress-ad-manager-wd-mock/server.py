#!/usr/bin/env python3
"""WordPress with Ad Manager WD: the export function of wp-admin reads any path (CVE-2019-25727).

AM_MODE   vuln (1.0.11) | patched (1.0.14: no path parameter, anonymous requests go to the login page)
AM_STATE  "" | "windows" (no /proc: empty download) | "catchall" (every path returns a kernel version)
AM_PREFIX directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("AM_MODE", "patched") == "vuln"
STATE = os.environ.get("AM_STATE", "")
PREFIX = os.environ.get("AM_PREFIX", "")
VERSION = "1.0.11" if VULN else "1.0.14"
PROC = "Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org) #1 SMP\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        args = parse_qs(url.query)
        if url.path == PREFIX + "/wp-content/plugins/ad-manager-wd/readme.txt":
            self._send(200, "=== Ad Manager by WD - Advanced Ad Manager plugin ===\nContributors: webdorado\n"
                            "Stable tag: %s\n" % VERSION, "text/plain")
        elif url.path == PREFIX + "/wp-admin/edit.php" and args.get("export") == ["export_csv"]:
            path = args.get("path", [""])[0]
            if STATE == "catchall":
                self._send(200, PROC, "text/plain")
            elif VULN:
                body = PROC if path == "/proc/version" and STATE != "windows" else ""
                self._send(200, body, "text/csv; charset=utf-8",
                           [("Content-Disposition", "attachment; filename=" + path.rsplit("/", 1)[-1])])
            else:
                self._send(302, "", headers=[("Location", PREFIX + "/wp-login.php")])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
