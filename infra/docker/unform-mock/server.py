#!/usr/bin/env python3
"""UnForm Server Manager mock — CVE-2025-34154 (/arc?fl= file read, fixed in 10.1.12).

UNFORM_MODE: vuln (Unix host), vuln_windows, patched (answers as the official Linux
package does to a refused file), catchall (passwd for every fl value), other (the
passwd file for a traversal, but no UnForm page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UNFORM_MODE", "patched")

LOGIN = (b"<!DOCTYPE html><html><head><title>UnForm 10.1</title></head><body>"
         b"<form id=\"loginform\" action=\"arc?\"><h4>UnForm Login</h4></form></body></html>")
REFUSED = b"Error: Invalid file specified.\n23/2 No such file or directory\n"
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
        fl = parse_qs(parts.query).get("fl", [""])[0]
        if not fl:
            self._send(200, b"<title>Files</title>" if MODE == "other" else LOGIN)
        elif MODE == "catchall":
            self._send(200, PASSWD)
        elif MODE in ("vuln", "other") and fl.endswith("../etc/passwd"):
            self._send(200, PASSWD)
        elif MODE == "vuln_windows" and fl.endswith("../windows/win.ini"):
            self._send(200, WININI)
        else:
            self._send(200, REFUSED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
