#!/usr/bin/env python3
"""QloApps home page, room page with the review token, and the hotel review controller.

QLO_MODE=vuln (1.7.0) validates an anonymous submission; patched (1.8.0) refuses it first.
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("QLO_MODE", "patched") == "vuln"
TOKEN = "89988cecc6cff20303365a1fedd94c15"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != "/index.php":
            self._send(404, "Not found", "text/plain")
        elif query.get("id_product") == ["2"]:
            self._send(200, f'<script>var x = {{"review_ajax_token":"{TOKEN}"}};</script>')
        else:
            link = "/en/rooms/2-general-room.html" if os.environ.get("QLO_REWRITE") else "/index.php?id_product=2&amp;controller=product"
            self._send(200, f'<meta name="generator" content="QloApps" /><a href="{link}">Room</a>')

    def do_POST(self):
        form = parse_qs(self._body())
        query = parse_qs(urlsplit(self.path).query)
        if query.get("module") != ["qlohotelreview"] or form.get("token") != [TOKEN]:
            self._send(500, "", "text/html")
            return
        general = "<ol><li>Invalid hotel ID.<\/li><li>Invalid order ID.<\/li><\/ol>"
        if VULN:
            body = '{"status":false,"errors":{"by_key":{"subject":"This field can not be empty."},"general":"%s"}}' % general
        else:
            body = '{"status":false,"errors":{"by_key":[],"general":["Invalid hotel ID.","You are not authorized to submit a review."]}}'
        self._send(200, body, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
