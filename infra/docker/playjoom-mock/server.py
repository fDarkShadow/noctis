#!/usr/bin/env python3
"""PlayJoom genre view. Modes: vuln, patched (integer catid), reflect (echoes the query), other (Joomla without PlayJoom)."""
import os
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("PLAYJOOM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def do_GET(self):
        url = urlsplit(self.path)
        params = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path != "/index.php" or params.get("option") != "com_playjoom" or MODE == "other":
            self._send(404, "<title>404 - Component not found</title>")
            return
        catid = params.get("catid", "")
        m = re.fullmatch(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", catid)
        if MODE == "vuln" and m:
            self._send(500, "<title>1105 - Error</title><p>XPATH syntax error: '~%d' SQL=SELECT pl.id, pl.attach_genre "
                       "FROM jos_jpplaylists AS pl</p>" % (int(m[1]) * int(m[2])))
        elif MODE == "reflect":
            self._send(200, "<p>jpplaylists %s</p>" % escape(catid))
        else:
            self._send(200, "<title>Joomla! - Genre: ROOT</title>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
