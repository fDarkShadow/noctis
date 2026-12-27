#!/usr/bin/env python3
"""FitNesse mock (CVE-2024-28128): Server header and title search page.

FITNESSE_MODE  vuln (20211030, title echoes the search), escaped (20211030 with the echo escaped),
               patched (20220815, escaped), other (another server echoing the search unescaped).
FITNESSE_ROOT  context root, "" (default) or e.g. "/fitnesse"
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FITNESSE_MODE", "patched")
ROOT = os.environ.get("FITNESSE_ROOT", "")
VERSION = "v20220815" if MODE == "patched" else "v20211030"


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return "nginx" if MODE == "other" else "FitNesse-" + VERSION

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(ROOT + "/"):
            return self._send(404, "Not found")
        query = parse_qs(url.query)
        if query.get("responder") == ["search"]:
            text = query.get("searchString", [""])[0]
            if MODE in ("patched", "escaped"):
                text = html.escape(text)
            return self._send(200, "<html><head><title>Title Search Results for '%s'</title></head><body></body></html>" % text)
        self._send(200, '<html><body><a href="%s/FrontPage"><span>FitNesse</span></a></body></html>' % ROOT)

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
