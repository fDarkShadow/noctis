#!/usr/bin/env python3
"""WordPress Revslider unauthenticated AJAX action mock (CVE-2015-5151).

REVSLIDER_MODE:
  vuln     revslider_ajax_action answers get_captions_css with success:true, unknown actions fail
  patched  the action needs a login: answers 0 / success:false
  echo     honeypot: every request answers the success JSON
REVSLIDER_DIR  optional install sub-directory (e.g. /blog)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("REVSLIDER_MODE", "patched")
DIR = os.environ.get("REVSLIDER_DIR", "")
OK = '{"success":true,"message":"Captions css loaded","data":".caption{color:#fff}"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        if MODE == "echo":
            self._send(200, OK)
        elif parts.path == DIR + "/wp-admin/admin-ajax.php" and q.get("action") == ["revslider_ajax_action"]:
            act = q.get("client_action", [""])[0]
            if MODE == "vuln" and act == "get_captions_css":
                self._send(200, OK)
            elif MODE == "vuln":
                self._send(200, '{"success":false,"message":"wrong ajax action: %s","is_redirect":false}' % act)
            else:
                self._send(200, "0", "text/html")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
