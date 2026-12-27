#!/usr/bin/env python3
# CodeProjects Restaurant Reservation System opening-time form (CVE-2024-37800).
# RRS_MODE: vuln echoes the posted date raw, patched encodes it.
# RRS_VARIANT: other = the same echo on another application. RRS_PREFIX: directory of the application.
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("RRS_MODE", "patched")
VARIANT = os.environ.get("RRS_VARIANT", "")
PREFIX = os.environ.get("RRS_PREFIX", "")
TITLE = "Some bistro" if VARIANT == "other" else "MonkaS. Restaurant"
FORM = '<form action="#footer" method="post"><input type="date" name="date"><button name="check_schedule">Check</button></form>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def page(self, extra=""):
        if self.path != PREFIX + "/index.php":
            code, body = 404, "Not found"
        else:
            code, body = 200, f"<!DOCTYPE html><html><head><title>{TITLE}</title></head><body>{FORM}{extra}</body></html>"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.page()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        if "check_schedule" not in form:
            return self.page()
        date = form.get("date", [""])[0]
        if MODE != "vuln":
            date = escape(date)
        self.page(f"<table><tr><th scope='row'><em>{date}</em></th><td>12:00</td></tr></table>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
