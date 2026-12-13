#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: username printed raw; patched: HTML-encoded;
# echo: reflects every parameter raw (witness must discard it)
MODE = os.environ.get("ROCKMONGO_MODE", "patched")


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
        if u.path in ("/", "/index.php"):
            q = parse_qs(u.query, keep_blank_values=True)
            if q.get("action", [""])[0] != "login.index":
                self._send(200, "<html><body>redirect</body></html>")
                return
            user = q.get("username", [""])[0]
            shown = user if MODE in ("vuln", "echo") else escape(user)
            extra = ""
            if MODE == "echo":
                extra = "".join(v for vs in q.values() for v in vs)
            self._send(200, '<html><head><title>RockMongo</title></head><body>'
                            '<div id="header"><a href="#">RockMongo</a></div>'
                            '<form method="post"><input type="text" name="username" value="%s"/>'
                            '</form>%s</body></html>' % (shown, extra))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
