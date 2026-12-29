#!/usr/bin/env python3
"""WeGIA message helper (log parameter), modelled on releases 3.5.0 and 3.5.1."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln | patched | php8 (old release, empty error without a session) | other
MODE = os.environ.get("WEGIA_MODE", "patched")
PREFIX = os.environ.get("WEGIA_PREFIX", "")
RELEASE = "1760356800" if MODE == "patched" else "1758888000"

LOGIN = ('<title>WeGIA - Web Gerenciador Institucional</title>\n'
         '<form action="./html/login.php" method="POST"></form>\n')
PAGES = ("/html/geral/modulos_visiveis.php", "/html/geral/editar_permissoes.php")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other" or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/index.php":
            return self._send(200, LOGIN)
        if path == "/.release":
            return self._send(200, RELEASE)
        if path not in PAGES:
            return self._send(404, "Not found")
        if MODE == "php8":
            return self._send(500)
        query = parse_qs(url.query)
        message = html.escape(query.get("msg", [""])[0])
        log = query.get("log", [""])[0] if "msg" in query else ""
        if MODE == "patched":
            log = html.escape(log)
        body = "<title>Editar</title>\n<div class='alert alert-success'>%s<pre>%s</pre></div>\n" % (message, log)
        self._send(302, body, [("Location", "/index.php")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
