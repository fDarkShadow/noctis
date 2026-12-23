#!/usr/bin/env python3
"""Restaurant-Management-System mock for CVE-2026-103229.

RMS_MODE: vuln (the quote breaks the query), patched (login required), hidden (errors not displayed),
other (another site). RMS_BASE is the installation directory.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("RMS_MODE", "patched")
BASE = os.environ.get("RMS_BASE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><title>Shop</title>You have an error in your SQL syntax delete1.php</html>")
        if self.path == BASE + "/admin/index.php":
            return self._send(200, '<html><head><title>Food Corner</title></head><img src="FoodCornerLogo.gif"></html>')
        if self.path == BASE + "/admin/delete1.php?id=%27":
            if MODE == "vuln":
                return self._send(200, "<b>Fatal error</b>: Uncaught mysqli_sql_exception: You have an error in "
                                  "your SQL syntax near the quote at line 1 in /var/www/html/admin/delete1.php:5")
            if MODE == "hidden":
                return self._send(200, '<script>alert("Deleted");</script>')
            return self._send(200, '<script>window.location="login.php";</script>')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
