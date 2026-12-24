#!/usr/bin/env python3
"""UnForm Server mock — CVE-2025-34350 (/arc?df=1&pp= file read, fixed in 10.1.15).

UNFORM_MODE: vuln (Unix host), vuln_windows, patched (refuses the path as the vendor's current
package does), catchall (passwd for every pp value), other (passwd for a traversal, no UnForm page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UNFORM_MODE", "patched")

PAGE = b"<!DOCTYPE html><html><head><title>UnForm 10.1</title></head><body></body></html>"
REFUSED = b"Error: Invalid file specified."
PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != "/arc":
            self._send(404, b"Not found", "text/plain")
            return
        query = parse_qs(parts.query)
        pp = query.get("pp", [""])[0]
        if not pp:
            self._send(200, b"<title>Files</title>" if MODE == "other" else PAGE)
        elif MODE == "catchall":
            self._send(200, PASSWD)
        elif "df" not in query:
            self._send(200, PAGE)
        elif MODE in ("vuln", "other") and pp.endswith("/etc/passwd"):
            self._send(200, PASSWD)
        elif MODE == "vuln_windows" and pp.lower().endswith("/windows/win.ini"):
            self._send(200, WININI)
        else:
            self._send(200, REFUSED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
