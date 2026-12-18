#!/usr/bin/env python3
"""NETGEAR ProSAFE Devices Detection mock (no CVE).

GET /, /login.htm, /login_new.asp

NGP_MODE
  vuln     / serves the switchInfo ProSAFE page
  login    only /login.htm serves <title>Netgear ProSAFE (second branch)
  asp      only /login_new.asp serves ProSAFE + <TITLE>NETGEAR (third branch)
  patched  generic pages without ProSAFE
  echo     every path serves the ProSAFE page (control must suppress it)
  partial  / has <title>netgear but none of the confirming markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NGP_MODE", "patched")
ROOT = '<html><head><title>NETGEAR Switch</title></head><body><div class="switchInfo">GS108Tv2 - 8-Port Gigabit Smart Switch (ProSAFE)</div></body></html>'
LOGIN = "<html><head><title>Netgear ProSAFE GS108T</title></head><body>login</body></html>"
ASP = "<HTML><HEAD><TITLE>NETGEAR GS724T</TITLE></HEAD><BODY>ProSAFE login</BODY></HTML>"
PARTIAL = "<html><head><title>netgear home</title></head><body>hello</body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, ROOT)
        if MODE == "vuln" and path == "/":
            return self._send(200, ROOT)
        if MODE == "login" and path == "/login.htm":
            return self._send(200, LOGIN)
        if MODE == "asp" and path == "/login_new.asp":
            return self._send(200, ASP)
        if MODE == "partial" and path == "/":
            return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
