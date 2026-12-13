#!/usr/bin/env python3
# Mock for the ZoneMinder index.php view parameter reflected XSS (CVE-2017-5367).
#
# ZM_MODE
#   vuln    : index.php writes view raw into the page.
#   patched : view is HTML-escaped.
#   echo    : every path under /zm and / is a ZoneMinder-titled page that reflects the raw query (never only index.php).
# ZM_DIR : install folder, default "/zm"; other folders answer 404.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ZM_MODE", "patched")
DIR = os.environ.get("ZM_DIR", "/zm")


def page(view):
    return ("<!DOCTYPE html><html><head><title>ZM - Console</title></head><body>"
            "<div id=\"content\" data-view=\"x\">ZoneMinder console %s</div></body></html>" % view)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        view = parse_qs(u.query).get("view", [""])[0]
        if MODE == "echo":
            self._send(200, page(unquote(u.query)))
        elif u.path in (DIR + "/index.php", DIR + "/", DIR):
            self._send(200, page(view if MODE == "vuln" else html.escape(view)))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
