#!/usr/bin/env python3
"""Copyscape store ancillary.asp mock. COPY_MODE: vuln (a quote in ID gives the JET error), patched (ID cast),
alwayserror (every ancillary.asp request prints the error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("COPY_MODE", "patched")
HOME = b'<html><head><title>Store</title></head><body><a href="http://www.copyscape.com/">web site content infringement by Copyscape"</a></body></html>'
ERR = (b"<html><body><font face=Arial size=2><p>Microsoft JET Database Engine</font> <font face=Arial size=2>"
       b"error '80040e14'</font><br><font face=Arial size=2>Syntax error in string in query expression "
       b"'ID = 54''.</font></body></html>").replace(b"Microsoft JET Database Engine</font>", b">Microsoft JET Database Engine<").replace(b"Syntax error in string", b">Syntax error in string")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/Copyscape/":
            return self._send(200, HOME)
        if u.path == "/Copyscape/ancillary.asp":
            v = (parse_qs(u.query).get("ID") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and "'" in v):
                return self._send(200, ERR)
            return self._send(200, b"<html><body>Ancillary page</body></html>")
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
