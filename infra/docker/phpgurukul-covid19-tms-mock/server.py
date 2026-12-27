#!/usr/bin/env python3
# PHPGurukul COVID19 Testing Management System: registered user search (CVE-2024-55268).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("COVID_MODE", "patched") == "vuln"
OTHER = os.environ.get("COVID_VARIANT") == "other"
TITLE = "Some Clinic Portal" if OTHER else "Covid19 Testing Management System | Registered User Testing"


def page(result=""):
    return (f"<html><head><title>{TITLE}</title></head><body>"
            '<form method="post"><input type="text" name="regmobilenumber">'
            f'<button type="submit" name="search">Search</button></form>{result}</body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path != "/covid-tms/registered-user-testing.php":
            return self.reply(404, "Not found")
        return self.reply(200, page())

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if urlsplit(self.path).path != "/covid-tms/registered-user-testing.php":
            return self.reply(404, "Not found")
        if "search" not in form:
            return self.reply(200, page())
        value = form.get("regmobilenumber", [""])[0]
        if not VULN:
            value = html.escape(value)
        return self.reply(200, page(f'<h4>Result against "{value}" keyword </h4>'))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
