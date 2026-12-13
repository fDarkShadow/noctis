#!/usr/bin/env python3
"""vBulletin 4 search.php mock. VB_MODE: vuln (a quote in messagegroupid[0] gives the Database error page),
patched (value cast), alwayserror (every search POST prints the error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("VB_MODE", "patched")
HOME = b"<html><head><meta name=\"generator\" content=\"vBulletin 4.1.3\"></head><body>Powered by vBulletin</body></html>"
ERR = (b"<html><body>Database error in vBulletin 4.1.3:\n\nInvalid SQL:\nSELECT * FROM socialgroupmessage WHERE groupid IN (''')\n\n"
       b"MySQL Error : You have an error in your SQL syntax\nError Number : 1064</body></html>")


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
        if u.path == "/index.php":
            return self._send(200, HOME)
        self._send(404, b"Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if u.path == "/search.php":
            v = (form.get("messagegroupid[0]") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and "'" in v):
                return self._send(200, ERR)
            return self._send(200, b"<html><body>No results found</body></html>")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
