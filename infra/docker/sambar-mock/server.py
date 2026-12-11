#!/usr/bin/env python3
"""Sambar sample CGI mock — testcgi.exe / environ.pl environment disclosure (CVE-2003-1284).

Environment:
  SAMBAR_MODE      vuln | patched (default)
                     vuln:    /cgi-bin/<script> prints the CGI environment
                     patched: sample scripts removed (404)
  SAMBAR_SCRIPT    exe | pl — which sample is installed in vuln mode (default exe)
  SAMBAR_WILDCARD  1 = every /cgi-bin path serves the environment page (catch-all) — must not be reported
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("SAMBAR_MODE", "patched")
SCRIPT = os.environ.get("SAMBAR_SCRIPT", "exe")
WILD = os.environ.get("SAMBAR_WILDCARD", "") == "1"
EXE = (b"<html><body><pre>SERVER_SOFTWARE=SAMBAR\nSCRIPT_FILENAME=c:\\sambar\\cgi-bin\\testcgi.exe\n"
       b"GATEWAY_INTERFACE=CGI/1.1\n</pre></body></html>")
PL = (b"<html><body><pre>SERVER_SOFTWARE=SAMBAR\nDOCUMENT_ROOT=c:\\sambar\\docs\n"
      b"GATEWAY_INTERFACE=CGI/1.1\n</pre></body></html>")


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
        path = urlsplit(self.path).path.lower()
        if WILD and path.startswith("/cgi-bin/"):
            self._send(200, EXE + PL)
        elif MODE == "vuln" and SCRIPT == "exe" and path == "/cgi-bin/testcgi.exe":
            self._send(200, EXE)
        elif MODE == "vuln" and SCRIPT == "pl" and path == "/cgi-bin/environ.pl":
            self._send(200, PL)
        else:
            self._send(404, b"<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
