#!/usr/bin/env python3
"""Anki media server mock (CVE-2024-32484).

ANKI_MODE
  vuln     24.04: an unknown path is repeated in a text/html 404 page
  patched  24.06 and later: the same text, served as text/plain
  escaped  text/html with the markup escaped
  other    a server that echoes the path but is not Anki (no waitress headers)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ANKI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "other" if MODE == "other" else "waitress"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return self.server_version

    def do_GET(self):
        path = unquote(urlsplit(self.path).path).lstrip("/")
        if MODE == "escaped":
            path = html.escape(path)
        body = ("Invalid path: " + path).encode()
        self.send_response(404)
        if MODE != "other":
            self.send_header("Access-Control-Allow-Origin", "127.0.0.1")
        self.send_header("Content-Type", "text/plain" if MODE == "patched" else "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
