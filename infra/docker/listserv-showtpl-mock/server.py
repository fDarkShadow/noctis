#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# LSV_MODE: vuln (SHOWTPL printed raw), patched (HTML-encoded), noerr (reflects raw but without the template error)
MODE = os.environ.get("LSV_MODE", "patched")
DIR = os.environ.get("LSV_DIR", "/cgi-bin/listserv").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == DIR + "/wa.exe":
            v = parse_qs(u.query).get("SHOWTPL", [None])[0]
            if v is None:
                return self._send(200, "<html><body>LISTSERV</body></html>")
            if MODE == "patched":
                v = html.escape(v, quote=True)
            err = "" if MODE == "noerr" else "The template could not be found: "
            return self._send(200, "<html><body>" + err + v + "</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
