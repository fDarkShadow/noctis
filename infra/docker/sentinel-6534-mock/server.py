#!/usr/bin/env python3
"""Novell Sentinel Log Manager mock (CVE-2012-6534: unauthenticated datastorageservice.rpc).

SENTINEL_MODE:
  vuln     the RPC servlet answers an anonymous call with its RPC error text
  patched  the RPC servlet refuses anonymous calls (401)
  echo     honeypot: every path answers 200 with the "The call ..." text, no logon page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SENTINEL_MODE", "patched")
LOGON = ("<html><body><h1>Novell Sentinel Log Manager</h1>"
         "<div>Novell Identity Audit</div></body></html>")
RPC_ERR = ("//EX[The call failed on the server; see server log for details]")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            self._send(200, RPC_ERR)
        elif self.path == "/novelllogmanager/views/logon.html":
            self._send(200, "<html><body><a>x</a><b>>Novell Sentinel Log Manager</b><i>>Novell Identity Audit<</i></body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n:
            self.rfile.read(n)
        if MODE == "echo":
            self._send(200, RPC_ERR)
        elif self.path == "/novelllogmanager/datastorageservice.rpc":
            if MODE == "vuln":
                self._send(500, RPC_ERR, "application/json")
            else:
                self._send(401, "Unauthorized")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
