#!/usr/bin/env python3
"""LabWiki from-parameter XSS mock under /labwiki. LABWIKI_MODE: vuln (raw "from" written into index.php), patched
(HTML-escaped), echo (the raw "from" of every path is written -> witness suppresses)."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("LABWIKI_MODE", "patched")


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
        v = (parse_qs(query).get("from") or [""])[0]
        if MODE == "patched":
            v = escape(v)
        return ("<html><head><title>LabWiki</title></head><body><a href=\"index.php\">My Lab</a> "
                "<a href=\"index.php?page=What_is_wiki\">What is Wiki</a>"
                "<form><input name=\"from\" value=\"%s\"></form></body></html>" % v)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo" and u.path.startswith("/labwiki/"):
            return self._send(200, self._page(u.query))
        if u.path != "/labwiki/index.php":
            return self._send(404, "Not found")
        self._send(200, self._page(u.query))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
