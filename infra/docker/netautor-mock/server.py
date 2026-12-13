#!/usr/bin/env python3
# Mock for Netautor Professional napro4/home/login2.php goback reflected
# cross-site scripting (CVE-2010-3489).
#
# NETAUTOR_MODE
#   vuln      : login2.php prints the goback parameter unescaped in the page.
#   patched   : same page, goback is HTML-escaped.
#   reflector : not Netautor's bug — every *.php path under /napro4/ prints
#               goback unescaped (generic reflector, stopped by the witness).
#   nobrand   : vulnerable login2.php but /napro4/index.php lacks the title.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("NETAUTOR_MODE", "patched")

INDEX = "<html><head><title>{t}</title></head><body>Welcome</body></html>"
LOGIN = ('<html><head><title>Login</title></head><body><form action="login2.php" method="post">'
         '<input type="hidden" name="goback" value="{g}"></form><p>{g}</p></body></html>')
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        goback = dict(parse_qsl(parts.query, keep_blank_values=True)).get("goback", "")
        if path == "/napro4/index.php":
            t = "Portal" if MODE == "nobrand" else "Netautor Professional Application Server"
            self._send(200, INDEX.format(t=t))
        elif path == "/napro4/home/login2.php":
            self._send(200, LOGIN.format(g=html.escape(goback) if MODE == "patched" else goback))
        elif MODE == "reflector" and path.startswith("/napro4/") and path.endswith(".php"):
            self._send(200, LOGIN.format(g=goback))
        else:
            self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
