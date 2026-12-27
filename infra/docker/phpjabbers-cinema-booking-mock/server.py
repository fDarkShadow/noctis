#!/usr/bin/env python3
"""PHPJabbers Cinema Booking System mock (CVE-2024-57427). PJCINEMA_MODE: vuln, patched, or other (another PHPJabbers product with the same echo)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PJCINEMA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        cookie = ("CarRental" if MODE == "other" else "CinemaBooking") + "=abc123; path=/"
        if u.path == "/index.php":
            return self._send(200, "<title>Login</title>", cookie)
        if u.path != "/preview.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        theme, hide = q.get("theme", [""])[0], q.get("hide", [""])[0]
        if MODE == "patched":
            theme, hide = html.escape(theme), html.escape(hide)
        self._send(200, '<link href="index.php?controller=pjFront&action=pjActionLoadCss&theme=%s" rel="stylesheet">'
                        '<script src="index.php?controller=pjFront&action=pjActionLoad&theme=%s&hide=%s"></script>' % (theme, theme, hide), cookie)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
