#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

# ULTRA_MODE: vuln (traversal in realm gives the mkdir error page), patched (realm filtered),
# echo (every request returns the error page)
MODE = os.environ.get("ULTRA_MODE", "patched")
LOGIN = '<html><head><link rel="stylesheet" href="/preauth/styles.css"></head><body>Login</body></html>'
ERR = ("<html><head><title>Error</title></head><body><pre>Error: mkdir /realms/../../../../bin/ "
       ": Permission denied at /opt/app/login.pm line 41</pre><p>>mkdir</p></body></html>")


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
        path, _, q = self.path.partition("?")
        if path != "/preauth/login.cgi":
            return self._send(404, "Not found")
        if MODE == "echo" and q:
            return self._send(200, ERR)
        if MODE == "vuln" and "realm=" in unquote(q) and "../" in unquote(q):
            return self._send(200, ERR)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
