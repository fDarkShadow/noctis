#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CMSCOUT_MODE", "patched") == "vuln"
DIR = os.environ.get("CMSCOUT_DIR", "/cmscout")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/index.php":
            return self._send(404, "<html><body>404 Not Found</body></html>")
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode()) if n else {}
        term = form.get("search", [""])[0]
        shown = term if VULN_MODE else escape(term)
        res = "<p>Search results for (%s)</p>" % shown if term else ""
        self._send(200, "<html><body><h1>Search</h1>%s<form method='post'>"
                        "<input name='search'></form><hr>Powered by CMScout 2.08</body></html>" % res)

    do_GET = do_POST = _page


if __name__ == "__main__":
    serve(Handler, HTTPServer)
