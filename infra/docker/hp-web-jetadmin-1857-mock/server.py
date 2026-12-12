#!/usr/bin/env python3
"""HP Web JetAdmin setinfo.hts traversal mock (CVE-2004-1857).

JETADMIN1857_MODE:
  vuln     setinfo.hts?setinclude=<path> includes <path> relative to the script directory
  patched  traversal sequences are rejected
  echo     honeypot: every request answers with the hptrace.ini text (the control must discard it)
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("JETADMIN1857_MODE", "patched")
SCRIPT_DIR = "/x/plugins/hpjdwm/script/test"
FILES = {"/hptrace.ini": "[Trace]\ntraceLogfile=C:\\Program Files\\HP Web Jetadmin\\log\\trace.log\n"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body>" + FILES["/hptrace.ini"] + "</body></html>")
        if parts.path != "/plugins/hpjdwm/script/test/setinfo.hts":
            return self._send(404, "<html><body>Not found</body></html>")
        inc = dict(parse_qsl(parts.query)).get("setinclude", "")
        if MODE == "vuln":
            target = posixpath.normpath(SCRIPT_DIR + "/" + unquote(inc))
            if target in FILES:
                return self._send(200, "<html><body>" + FILES[target] + "</body></html>")
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
