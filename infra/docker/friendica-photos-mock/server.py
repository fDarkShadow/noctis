#!/usr/bin/env python3
"""Friendica public photo pages. Modes: vuln, patched, nophoto (vulnerable, no public photo), other."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("FRIENDICA_MODE", "patched")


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
        path, _, query = self.path.partition("?")
        if MODE == "other":
            return self._send(200, '{"version":"2025.01","platform":"other"}')
        if path == "/friendica/json":
            version = "2026.08" if MODE == "patched" else "2026.05"
            return self._send(200, json.dumps({"version": version, "platform": "friendica"}, indent=4))
        if path == "/directory":
            return self._send(200, '<a href="http://m/profile/alice">Alice</a>', "text/html")
        if path == "/photos/alice":
            link = "" if MODE == "nophoto" else '<a href="photos/alice/album/486f6c6964617973">Holidays</a>'
            return self._send(200, "<html>%s</html>" % link, "text/html")
        if path == "/photos/alice/album/486f6c6964617973":
            return self._send(200, '<a href="photos/alice/image/16917373026b2bbec29cdbe290572893">p</a>', "text/html")
        if path == "/photos/alice/image/16917373026b2bbec29cdbe290572893":
            m = re.search(r"';SELECT SLEEP\((\d+)\)", unquote(query))
            if m and MODE == "vuln":
                time.sleep(min(int(m.group(1)), 10))
            return self._send(200, "<html>photo</html>", "text/html")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
