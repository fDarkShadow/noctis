#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("UEDITOR_MODE", "patched") == "vuln"
VARIANT = os.environ.get("UEDITOR_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        sources = parse_qs(body).get("source[]", [])
        if VARIANT == "echo":
            self._send(200, body)
        elif u.path != "/ueditor/net/controller.ashx" or u.query != "action=catchimage":
            self._send(404, "Not found")
        elif sources:
            self._send(500, "The scanner must not send a source")
        elif VARIANT == "other":
            self._send(200, '{"state":"ERROR"}')
        elif VULN:
            self._send(200, '{"state":"\u53c2\u6570\u9519\u8bef\uff1a\u6ca1\u6709\u6307\u5b9a\u6293\u53d6\u6e90"}', "text/plain; charset=utf-8")
        else:
            self._send(200, '{"state":"Login required"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
