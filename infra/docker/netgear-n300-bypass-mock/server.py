#!/usr/bin/env python3
"""NETGEAR N300 BRS_netgear_success.html authentication bypass mock (no CVE).

N300_MODE:
  vuln     / answers 401 (realm NETGEAR) until /BRS_netgear_success.html has been requested, then 200
  patched  / always answers 401
  open     honeypot: / answers 200 with the router page from the start
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("N300_MODE", "patched")
STATE = {"setup_done": False}
PAGE = ("<html><head><title>NETGEAR Router</title></head><body>"
        "<script>var firstpage_var = 1; function enable_action() {}</script></body></html>")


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

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/BRS_netgear_success.html":
            if MODE == "vuln":
                STATE["setup_done"] = True
            self._send(200, "<html><body>BRS success</body></html>")
        elif path == "/":
            if MODE == "open" or (MODE == "vuln" and STATE["setup_done"]):
                self._send(200, PAGE)
            else:
                self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="NETGEAR N300"'})
        else:
            self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
