#!/usr/bin/env python3
"""Mock for CVE-2009-3528 — MyMsg <= 1.0.3 (version shown on Login.php).

Login.php prints "MyMsg <MYMSG_VERSION>" (default 1.0.3) in the page; any other path is 404.
MYMSG_DIR (e.g. /mymsg) serves the application under a sub-directory.
MYMSG_LAYOUT: normal (default) | unversioned (MyMsg page without a version) |
              other (a page that is not MyMsg but carries a version-like string).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("MYMSG_VERSION", "1.0.3")
BASE = os.environ.get("MYMSG_DIR", "").rstrip("/")
LAYOUT = os.environ.get("MYMSG_LAYOUT", "normal")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path != BASE + "/Login.php":
            return self._send(404, "Not found")
        if LAYOUT == "other":
            return self._send(200, "<html><body>Intranet portal 2.4.1 login</body></html>")
        if LAYOUT == "unversioned":
            return self._send(200, "<html><body><h1>MyMsg</h1><form>Login</form></body></html>")
        self._send(200, "<html><title>MyMsg</title><body><form>Login</form><hr>Powered by MyMsg %s</body></html>" % VERSION)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
