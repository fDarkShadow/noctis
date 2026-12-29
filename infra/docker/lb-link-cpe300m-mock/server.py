#!/usr/bin/env python3
"""LB-Link BL-CPE300M web UI mock (CVE-2025-51569).

The real home page and reply body are not published: both shapes here are assumed. LBLINK_MODE:
  vuln     cmd is reflected as is in a text/html reply
  patched  the characters < > " are encoded
  other    same goform reflection behind another vendor's page (not reported)
  zte      same reflection behind a ZTE hotspot page (not reported)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("LBLINK_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in ("/", "/index.html"):
            title = "Acme Router" if MODE == "other" else "4G Mobile Hotspot"
            body = "ZTE Corporation" if MODE == "zte" else ""
            return self._send(200, "<html><head><title>%s</title></head><body>%s</body></html>" % (title, body))
        if url.path == "/goform/goform_get_cmd_process":
            cmd = parse_qs(url.query).get("cmd", [""])[0]
            if MODE == "patched":
                cmd = html.escape(cmd)
            return self._send(200, '{"%s":""}' % cmd)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
