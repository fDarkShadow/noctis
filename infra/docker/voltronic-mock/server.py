#!/usr/bin/env python3
"""Voltronic SNMP Web Pro mock: upload.cgi traversal and client-side login script."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VOLTRONIC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _catchall(self):
        # Honeypot: the same passwd file for any request.
        if MODE == "catchall":
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            return True
        return False

    def do_GET(self):
        if self._catchall():
            return
        path, _, query = self.path.partition("?")
        if MODE == "other":
            return self._send(200, "<html><body>It works</body></html>", "text/html")
        if path == "/commJS/login.js":
            if MODE == "vuln":
                js = "function chkLogin(){ if(localStorage.getItem('loginLevel')){ location.href='main.html'; } }\n"
            else:
                js = "function chkLogin(){ fetch('/cgi-bin/session.cgi'); localStorage.setItem('language', 'en'); }\n"
            return self._send(200, js, "application/javascript")
        if path == "/cgi-bin/upload.cgi":
            if MODE == "vuln" and re.search(r"(^|&\??)params=(\.\./)+etc/passwd", query):
                return self._send(200, "root:x:0:0:root:/root:/bin/sh\n", "application/octet-stream")
            return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
