#!/usr/bin/env python3
"""Mock Telerik Report Server — CVE-2024-4358 unauthenticated /Startup/Register.

Vuln mode: the Register action is reachable on a configured server. Like the
real StartupController it validates the model first: an invalid form (empty
username, bad e-mail, mismatched passwords) re-renders the registration form
with errors; a valid one would "create" the account and redirect. The mock never
stores anything.
Patched mode: setup is complete, so /Startup/Register redirects to the login
page and /Token refuses every grant.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("TELERIK_MODE", "patched") == "vuln"

LOGIN_HTML = ("<html><head><title>Log in | Telerik Report Server</title></head>"
              "<body><h1>Telerik Report Server</h1></body></html>")

REGISTER_FORM = (
    "<html><head><title>Register | Telerik Report Server</title></head><body>"
    "<form action=\"/Startup/Register\" method=\"post\">"
    "<div class=\"validation-summary-errors\"><ul>{errors}</ul></div>"
    "<input name=\"Username\" type=\"text\" value=\"\" />"
    "<input name=\"Email\" type=\"email\" value=\"\" />"
    "<input name=\"Password\" type=\"password\" />"
    "<input name=\"ConfirmPassword\" type=\"password\" />"
    "</form></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_form(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def do_POST(self):
        form = self._read_form()

        if self.path == "/Startup/Register":
            if not VULN_MODE:
                self._send(302, "", ct="text/html", headers={"Location": "/Account/Login"})
                return
            errors = []
            if not form.get("Username"):
                errors.append("The Username field is required.")
            if not re.match(r"^[^@\s]+@[^@\s]+$", form.get("Email", "")):
                errors.append("The Email field is not a valid e-mail address.")
            if form.get("Password", "") != form.get("ConfirmPassword", ""):
                errors.append("The password and confirmation password do not match.")
            if errors:
                body = REGISTER_FORM.format(errors="".join(f"<li>{e}</li>" for e in errors))
                self._send(200, body, ct="text/html")
            else:
                self._send(302, "", ct="text/html", headers={"Location": "/Report/Index"})

        elif self.path == "/Token":
            self._send(400, '{"error":"invalid_grant"}')

        else:
            self._send(404, '{"error":"Not Found"}')

    def do_GET(self):
        self._send(200, LOGIN_HTML, ct="text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
