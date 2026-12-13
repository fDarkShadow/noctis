#!/usr/bin/env python3
# Mock for phlyMail Lite 4.03.04, frontend/derefer.php open redirect.
#
# PHLY_MODE
#   vuln     : derefer.php redirects (302) to the go parameter.
#   patched  : derefer.php only redirects to the host's own index.php.
#   anyredir : not phlyMail (no marker), every path redirects to its go parameter.
# PHLY_DIR  install folder, default "" (web root); other paths answer 404 (anyredir answers everywhere).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHLY_MODE", "patched")
DIR = os.environ.get("PHLY_DIR", "")
LOGIN = ("<html><body><h1>phlyMail Lite</h1><form><label>Benutzername:</label><input name='user'>"
         "<label>Passwort:</label><input name='pass' type='password'><a href='#'>Passwort vergessen?</a></form></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "anyredir":
            return self._send(302, "", [("Location", q.get("go", "/"))])
        if parts.path == DIR + "/index.php":
            return self._send(200, LOGIN)
        if parts.path == DIR + "/frontend/derefer.php":
            go = q.get("go", "")
            if MODE == "vuln":
                return self._send(302, "", [("Location", go)])
            return self._send(302, "", [("Location", DIR + "/index.php")])
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
