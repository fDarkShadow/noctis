#!/usr/bin/env python3
""""""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TB_MODE", "patched")


def readme(title, version):
    return ("=== " + title + " ===\nContributors: noctis\nStable tag: " + version
            + "\n\n== Changelog ==\n\n= " + version + " =\n* Update\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        prefix = "/blog" if MODE == "subdir" else ""
        if path == prefix + "/wp-content/plugins/truebooker-appointment-booking/readme.txt":
            if MODE == "other":
                self._send(200, readme("Another Booking", "1.0"), "text/plain")
            else:
                title = "TrueBooker - Appointment Booking and Scheduler System"
                self._send(200, readme(title, "1.2.4" if MODE == "patched" else "1.2.3"), "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
