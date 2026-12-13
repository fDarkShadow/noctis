#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# WINMAIL_MODE: vuln (/admin/chgpwd.php shows the fatal error), patched (login redirect), catchall (every path shows it)
MODE = os.environ.get("WINMAIL_MODE", "patched")
PAGE = ("<br><b>Fatal error</b>: Call to a member function on a non-object in "
        "<b>C:\\Winmail\\server\\webmail\\admin\\chgpwd.php</b> on line 12<br>")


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
        p = urlsplit(self.path).path
        if MODE == "catchall" or (MODE == "vuln" and p == "/admin/chgpwd.php"):
            return self._send(200, PAGE)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
