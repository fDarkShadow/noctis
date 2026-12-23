#!/usr/bin/env python3
"""TheCartPress tcp_register_and_login_ajax mock (CVE-2021-47932).

TCP_MODE
  vuln     the action answers anonymous visitors
  patched  the plugin is not active: admin-ajax answers "0"
  version  the action is blocked (403), only the plugin readme.txt answers
  french   like vuln, with the translated message
  blanket  every POST answers "User name is required" (must not be reported)
TCP_VERSION  Stable Tag of the readme (default 1.5.3.6, "none": no readme)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("TCP_MODE", "patched")
VERSION = os.environ.get("TCP_VERSION", "none")
README = "=== TheCartPress eCommerce Shopping Cart ===\nContributors: thecartpress\nStable Tag: %s\n\n== Description ==\n"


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
        if self.path == "/wp-content/plugins/thecartpress/readme.txt" and VERSION != "none":
            return self._send(200, README % VERSION, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        action = (parse_qs(self.rfile.read(length).decode()).get("action") or [""])[0]
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "version":
            return self._send(403, "Forbidden")
        if MODE == "french" and action == "tcp_register_and_login_ajax":
            return self._send(200, '"Le nom d\'utilisateur est requis"')
        if MODE == "blanket" or (MODE == "vuln" and action == "tcp_register_and_login_ajax"):
            return self._send(200, '"User name is required"')
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
