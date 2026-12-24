#!/usr/bin/env python3
# web2Project login page. vuln: 4.0.2; patched: 5.0.0; closed: 4.0.2 without self-registration.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("W2P_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other" or self.path != "/index.php":
            self._send(404, "Not found")
            return
        version = "5.0.0" if MODE == "patched" else "4.0.2"
        signup = "" if MODE == "closed" else (
            "<p><a href=\"javascript: void(0);\" onclick=\"javascript:window.location='./newuser.php'\">New Account</a></p>")
        self._send(200, (
            '<html><head><title>w2P</title><title>Lab :: web2Project Login</title>'
            '<meta name="Version" content="%s" /></head><body><img alt="web2Project Home" />'
            '<form method="post" action="index.php" name="loginform"></form>%s</body></html>') % (version, signup), "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
