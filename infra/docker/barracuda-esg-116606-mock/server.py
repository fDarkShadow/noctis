#!/usr/bin/env python3
# Barracuda Spam & Virus Firewall / ESG login page (CVE-2026-116606): title and barracuda.css?v=
# marker as matched by published fingerprints.
# BESG_MODE: vuln, patched, webfilter (another Barracuda product).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BESG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/cgi-mod/index.cgi":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        version = "9.4.0.033" if MODE == "patched" else "9.4.0.027"
        title = "Web Filter" if MODE == "webfilter" else "Barracuda Spam &amp; Virus Firewall"
        body = ('<html><head><title>%s: Welcome</title><link rel="stylesheet" type="text/css" '
                'href="/barracuda.css?v=%s"></head><body></body></html>' % (title, version)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
