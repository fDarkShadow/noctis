#!/usr/bin/env python3
"""Joomla com_smf itemid XSS mock under /joomla. SMF_MODE: vuln (raw "itemid" written into index.php?option=com_smf), patched
(HTML-escaped), echo (the raw value on every /joomla/ script -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SMF_MODE", "patched")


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

    def _page(self, query):
        v = (parse_qs(query).get("itemid") or [""])[0]
        if MODE == "patched":
            v = escape(v, quote=True)
        return "<html><head><title>forum</title></head><body><a href=\"index.php?option=com_smf&amp;itemid=%s\">com_smf</a></body></html>" % v

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo" and u.path.startswith("/joomla/"):
            return self._send(200, self._page(u.query))
        if u.path != "/joomla/index.php":
            return self._send(404, "Not found")
        self._send(200, self._page(u.query))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
