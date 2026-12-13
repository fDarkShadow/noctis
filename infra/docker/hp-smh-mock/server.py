#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("HPSMH_MODE", "patched") == "vuln"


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

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/hpdiags/globals.php":
            return self._send(404, "<html><body>404 Not Found</body></html>")
        tab = parse_qs(u.query).get("tabpage", ["summary"])[0]
        shown = tab if VULN_MODE else escape(tab, quote=True)
        self._send(200, '<html><head><script>var page="%s.php";</script></head>'
                        "<body>HP Insight Diagnostics</body></html>" % shown)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
