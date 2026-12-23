#!/usr/bin/env python3
"""Bolo blog GET /articles password disclosure (CVE-2026-129493).

BOLO_MODE=vuln       : one article carries a view password
BOLO_MODE=vuln_page2 : only an article of the second page has a password
BOLO_MODE=vuln_empty : the field is exposed but every password is empty
BOLO_MODE=patched    : the field is no longer returned
BOLO_MODE=other      : same JSON from a server that is not Bolo
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BOLO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/start":
            link = "" if MODE == "other" else '<a href="https://github.com/adlered/bolo-solo">Bolo on GitHub</a>'
            self._send(200, "<html><head><title>login</title></head><body>%s</body></html>" % link)
        elif path == "/articles":
            article = {"articleTitle": 'private "articleViewPwd":"x" note', "articleViewPwd": ""}
            if MODE in ("vuln", "other"):
                article["articleViewPwd"] = "noctis-mock-secret"
            if MODE == "patched":
                del article["articleViewPwd"]
            pages = 1
            if MODE == "vuln_page2":
                pages = 2
                if self.path.endswith("?p=2"):
                    article["articleViewPwd"] = "noctis-mock-secret"
            body = {"sc": True, "rslts": {"pagination": {"paginationPageCount": pages}, "articles": [article]}}
            self._send(200, json.dumps(body, separators=(",", ":")), "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
