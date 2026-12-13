#!/usr/bin/env python3
# Mock for phpGedView 2.61 authentication_index.php PGV_BASE_DIRECTORY remote file inclusion.
#
# PGV_MODE
#   vuln     : the value is used to build an include path; the failed include prints <value>authenticate.php.
#   patched  : the parameter is ignored.
#   echo     : every path prints every query value (and the raw query string), unmodified.
# PGV_DIR  install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PGV_MODE", "patched")
DIR = os.environ.get("PGV_DIR", "")


class Handler(BaseHTTPRequestHandler):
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
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s %s</body></html>" % (parts.query, " ".join(q.values())))
            return
        if parts.path != DIR + "/authentication_index.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "vuln" and "PGV_BASE_DIRECTORY" in q:
            self._send(200, "<br /><b>Warning</b>: main(%sauthenticate.php): failed to open stream in <b>authentication_index.php</b> on line <b>29</b><br />" % q["PGV_BASE_DIRECTORY"])
            return
        self._send(200, "<html><body>phpGedView login</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
