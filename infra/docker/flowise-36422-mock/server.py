#!/usr/bin/env python3
"""Flowise: front page and the 404 of GET /api/v1/chatflows/<id>. Vulnerable mode repeats the identifier as
sent (release 1.4.3), patched mode drops the tag as the later sanitising middleware does."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("FLOWISE_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        prefix = "/api/v1/chatflows/"
        if path == "/":
            self._send(200, "<!DOCTYPE html><html><head><title>Flowise - Low-code LLM apps builder</title></head></html>")
        elif path.startswith(prefix):
            flow = unquote(path[len(prefix):])
            if not VULN:
                flow = flow.split("<")[0]
            self._send(404, "Chatflow %s not found" % flow)
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
