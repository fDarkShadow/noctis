#!/usr/bin/env python3
"""NETGEAR DGN2200v1 management page mock — CVE-2019-17373.

Modes (NETGEAR_DGN_MODE):
  vuln         /WAN_wan.htm needs login (401) but a URL ending in .gif/.jpg is served.
  vuln_retry   same, but the first image-suffix request is still refused (401).
  patched      401 for every variant.
  patched_open /WAN_wan.htm is served without login even on the bare path (public page,
               nothing bypassed).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NETGEAR_DGN_MODE", "patched")
_hits = {"img": 0}

PAGE = "<html><head><title>WAN Setup</title></head><body>WAN Setup page</body></html>"
DENIED = "<html><head><title>401 Unauthorized</title></head><body>Unauthorized</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _denied(self):
        self._send(401, DENIED, {"WWW-Authenticate": 'Basic realm="NETGEAR DGN2200"'})

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path != "/WAN_wan.htm":
            self._send(404, "Not found")
            return
        if MODE == "patched_open":
            self._send(200, PAGE)
            return
        img = query.endswith((".gif", ".jpg"))
        if MODE in ("vuln", "vuln_retry") and img:
            _hits["img"] += 1
            if MODE == "vuln_retry" and _hits["img"] == 1:
                self._denied()
                return
            self._send(200, PAGE)
            return
        self._denied()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
