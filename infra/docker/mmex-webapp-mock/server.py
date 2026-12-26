#!/usr/bin/env python3
"""CVE-2024-41617: vuln, patched, authoff (login disabled by configuration), other (catch-all)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MMEX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        table = "<table class = 'table'><tbody></tbody></table>"
        if path == "/index.php" and MODE != "other":
            return self._send(200, '<meta name="apple-mobile-web-app-title" content="MMEX">'
                                   '<img src="res/mmex.png" alt="Money Manager Ex Logo">')
        if MODE == "other":
            return self._send(302, table, extra=[("Location", "index.php")])
        if path == "/attachments.php":
            if MODE == "vuln":
                return self._send(302, table, extra=[("Location", "index.php")])
            if MODE == "authoff":
                return self._send(200, table)
            return self._send(302, "", extra=[("Location", "index.php")])
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
