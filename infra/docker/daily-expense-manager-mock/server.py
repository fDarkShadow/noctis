#!/usr/bin/env python3
"""Daily Expense Manager: index.php, login.php and register.php. DEM_MODE: vuln, patched, other (not the product),
confirm_only (only confirm_password is printed unescaped)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("DEM_MODE", "patched")
PREFIX = os.environ.get("DEM_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _field(self, name, value):
        if MODE == "patched" or (MODE == "confirm_only" and name == "password"):
            value = html.escape(value)
        return '<input name="%s" class="form-control" value="%s">' % (name, value)

    def do_GET(self):
        if self.path == PREFIX + "/index.php":
            title = "Login" if MODE == "other" else "Daily Expenses Manager"
            self._send(200, '<head>\n<title>%s</title>\n</head>\n<script>$.ajax({type: "POST",\nurl: "check.php",\n});</script>\n' % title)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode(), keep_blank_values=True).items()}
        if self.path == PREFIX + "/login.php" and not form.get("password"):
            self._send(200, "<h2>Login</h2><form>" + self._field("username", form.get("username", "")) + "</form>")
        elif self.path == PREFIX + "/register.php" and not form.get("username"):
            self._send(200, "<h2>Sign Up</h2><form>" + self._field("password", form.get("password", ""))
                       + self._field("confirm_password", form.get("confirm_password", "")) + "</form>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
