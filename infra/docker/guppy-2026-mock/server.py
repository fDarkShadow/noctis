#!/usr/bin/env python3
"""GuppY home page mock (CVE-2026-146750, CVE-2026-146751).

GP26_MODE:
  vuln     index.php carries the GuppY 6.00.22 header comment
  patched  index.php carries the GuppY 6.00.23 header comment
  other    another CMS that only mentions GuppY in its page text
GP26_DIR: install folder, default "" (web root); other paths answer 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GP26_MODE", "patched")
DIR = os.environ.get("GP26_DIR", "").rstrip("/")


def page():
    if MODE == "other":
        return ("<!DOCTYPE html><html><head><title>Blog</title></head><body>"
                "<p>We moved from GuppY v4.6.0 to another CMS.</p></body></html>")
    version = "6.00.22" if MODE == "vuln" else "6.00.23"
    return ("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
            "<!--[  GuppY v%s CeCILL Copyright (C) 2004-2025 by Laurent Duveau - https://www.freeguppy.org/  ]-->\n"
            "<meta name=\"generator\" content=\"GuppY CMS\" />\n"
            "<title>Home</title></head><body></body></html>" % version)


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
        if urlsplit(self.path).path == DIR + "/index.php":
            self._send(200, page())
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
