#!/usr/bin/env python3
"""Mock for the NetWare 6.0 Tomcat examples source viewer (CVE-2000-1210).

Vuln (NW1210_MODE=vuln): /examples/jsp/source.jsp?<traversal>system/autoexec.ncf answers 200
  with the AUTOEXEC.NCF text ("SYS:\\SYSTEM..."); any other file name answers 404.
Patched: the viewer answers 404.
Catchall: every path answers 200 with the same AUTOEXEC.NCF text — the feed's control request
  for an absent file must suppress the finding.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NW1210_MODE", "patched")
AUTOEXEC = (
    "# AUTOEXEC.NCF\r\nfile server name NW6-SRV\r\nserverid 1A2B3C4D\r\n"
    "SEARCH ADD SYS:\\JAVA\\BIN\r\nload SYS:\\SYSTEM\\TOMCAT.NCF\r\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1] if self.requestline.count(" ") >= 2 else self.path
        if MODE == "catchall":
            return self._send(200, AUTOEXEC)
        if MODE == "vuln" and raw.startswith("/examples/jsp/source.jsp?") and raw.lower().endswith("/system/autoexec.ncf"):
            return self._send(200, AUTOEXEC)
        self._send(404, "Not Found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
