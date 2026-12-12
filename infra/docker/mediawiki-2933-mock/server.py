#!/usr/bin/env python3
"""MediaWiki API version mock (CVE-2015-2933).

MW2933_VERSION: version announced in the "generator" field of api.php siteinfo (default 1.23.9).
MW2933_DIR: MediaWiki folder, default ""; other paths answer 404.
MW2933_MODE: "hidden" returns a siteinfo reply without a generator field.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VERSION = os.environ.get("MW2933_VERSION", "1.23.9")
DIR = os.environ.get("MW2933_DIR", "")
MODE = os.environ.get("MW2933_MODE", "")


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
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        if parts.path == DIR + "/api.php" and q.get("action") == ["query"] and q.get("meta") == ["siteinfo"]:
            general = {"mainpage": "Main Page", "base": "http://wiki/Main_Page", "sitename": "Wiki"}
            if MODE != "hidden":
                general["generator"] = "MediaWiki " + VERSION
            self._send(200, json.dumps({"query": {"general": general}}), "application/json")
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
