#!/usr/bin/env python3
"""Index Server sqlqhit.asp mock — directory structure disclosure (CVE-2001-0986).

Environment:
  SQLQHIT_MODE      vuln | patched (default)
                      vuln:    <dir>/sqlqhit.asp?CiColumns=*&CiScope=webinfo lists the result table
                      patched: the sample page is removed (404)
  SQLQHIT_DIR       install path ("" = web root, or "/iissamples/issamples")
  SQLQHIT_WILDCARD  1 = every .asp path answers with the result table (catch-all) — must not be reported
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SQLQHIT_MODE", "patched")
DIR = os.environ.get("SQLQHIT_DIR", "").rstrip("/")
WILD = os.environ.get("SQLQHIT_WILDCARD", "") == "1"
PAGE = (b"<html><body><h2>Index Server Sample Query Results</h2><table border=1>"
        b"<tr><th>VPATH</th><th>PATH</th><th>CHARACTERIZATION</th></tr>"
        b"<tr><td>/</td><td>C:\\InetPub\\wwwroot\\default.htm</td><td>Welcome</td></tr>"
        b"</table></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        ok = q.get("CiColumns") == ["*"] and q.get("CiScope") == ["webinfo"]
        if WILD and u.path.lower().endswith(".asp"):
            self._send(200, PAGE)
        elif MODE == "vuln" and u.path == DIR + "/sqlqhit.asp" and ok:
            self._send(200, PAGE)
        else:
            self._send(404, b"<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
