#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("HOUSE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        body = body.encode()
        self.send_response(code)
        headers = headers or {}
        headers.setdefault("Content-Type", "text/html; charset=UTF-8")
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        title = "Phone Store" if MODE == "other" else "House Rental Management System"
        if MODE == "catchall":
            self._send(200, f"<title>{title}</title>")
        elif path == "/index.php":
            self._send(200, f"<title>{title}</title><form>Login</form>")
        elif path in ("/booking.php", "/owner.php", "/tenant.php"):
            if MODE in ("vuln", "other"):
                self._send(200, f"<nav>{title}</nav><table></table>")
            else:
                self._send(302, "", {"Location": "index.php"})
        else:
            self._send(404, "Not found")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
