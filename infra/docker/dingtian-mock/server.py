#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: DT-R002 serves its configuration; status: only the two-relay status page; r008: eight-relay model;
# session: HTTP session check on; patched: another web application
MODE = os.environ.get("DINGTIAN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def _readme(self, slug, title, version):
        if urlsplit(self.path).path == "/wp-content/plugins/%s/readme.txt" % slug:
            self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        else:
            self._send(404, "Not found")

    CONFIG = ('{"status":0,"network":{"hw_ver":"V3.6J","sw_ver":"V3.1.3684A","model":"Dingtian %s","sn":1},'
              '"relay_connect":{"relay_pw":4660}}')

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE in ("vuln", "r008") and path == "/api/v2/config.cgi":
            return self._send(200, self.CONFIG % ("DT-R002" if MODE == "vuln" else "DT-R008"), "application/json")
        if MODE in ("vuln", "status") and path == "/relay_cgi_load.cgi":
            return self._send(200, "&0&2&1&0&")
        if MODE == "r008" and path == "/relay_cgi_load.cgi":
            return self._send(200, "&0&8&0&0&0&0&0&0&0&0&")
        if MODE == "session" and path in ("/api/v2/config.cgi", "/relay_cgi_load.cgi"):
            return self._send(200, "&302&/&")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
