#!/usr/bin/env python3
"""Mock of a WordPress site for CVE-2024-13829: vuln, patched or other (no plugin)."""
import datetime
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
DIR = os.environ.get("MOCK_DIR", "")
README = "=== WordPress form builder plugin for contact forms, surveys and quizzes - Tripetto ===\nStable tag: %s\n" % ("8.0.9" if MODE == "patched" else "8.0.8")


def last_month():
    d = datetime.date.today().replace(day=1) - datetime.timedelta(days=1)
    return "/wp-content/uploads/%04d/%02d/tripetto/" % (d.year, d.month)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            self._send(404, "Not Found")
            return
        if path == DIR + "/wp-content/plugins/tripetto/readme.txt":
            self._send(200, README)
        elif MODE == "vuln" and path == DIR + last_month():
            self._send(200, "<html><head><title>Index of " + path + "</title></head><body><h1>Index of " + path + "</h1></body></html>", "text/html")
        elif MODE == "nolisting" and path == DIR + last_month():
            self._send(200, "<html><body>Welcome</body></html>", "text/html")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
