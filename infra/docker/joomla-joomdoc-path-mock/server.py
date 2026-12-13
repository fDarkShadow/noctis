#!/usr/bin/env python3
"""Joomla JoomDOC path disclosure mock under /joomla. JOOMDOC_MODE: vuln (403 error page repeating the requested
path in its title), patched (generic 404 page), echo (the same canned 403 page whatever the path -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("JOOMDOC_MODE", "patched")


def page(path):
    return ("<!DOCTYPE html><html><head><title>Error: 403 JERROR_ALERTNOAUTHOR - documents - %s</title></head>"
            "<body><h1>An error has occurred while processing your request.</h1></body></html>" % path)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        if u.path != "/joomla/index.php" or q.get("option") != "com_joomdoc":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(403, page(q.get("path", "")))
        if MODE == "echo":
            return self._send(403, page("'Application Forms"))
        self._send(404, "<html><head><title>Error: 404 Not Found</title></head><body>An error has occurred.</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
