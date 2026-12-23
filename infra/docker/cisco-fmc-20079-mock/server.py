#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FMC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        about = ("<html><title>About</title><h1>Cisco Secure Firewall Management Center</h1>"
                 "<table><tr><td>Model</td></tr><tr><td>Hostname</td></tr><tr><td>OS</td></tr></table></html>")
        if MODE == "other" or self.path != "/help/about.cgi":
            self._send(404, "Not found")
        elif MODE == "open":
            self._send(200, about)
        elif (MODE == "vuln" and cookie == "CGISESSID=csm_processes") or (MODE == "anycookie" and cookie):
            self._send(200, about)
        else:
            self._send(302, "Invalid session ID", headers=[("Location", "/ui/login")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
