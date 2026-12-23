#!/usr/bin/env python3
"""CodeAstro Membership Management System mock (CVE-2025-70148, CVE-2025-70150).

MEMBERSHIP_MODE
  vuln      delete_members.php and print_membership_card.php run without a session
  patched   both redirect to the login page
  other     another application's login page, with the same redirects
  catchall  every path redirects the same way
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MEMBERSHIP_MODE", "patched")
TARGETS = {"/delete_members.php": "manage_members.php", "/print_membership_card.php": "members_list.php"}
LOGIN = (b'<title>Membership Management - codeastro.com</title>'
         b'<a href=""><b>Membership Management</b> System</a><p>Log in to start your session</p>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", location=None):
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/index.php":
            self._send(200, b"<title>Member area</title>" if MODE == "other" else LOGIN)
        elif MODE == "catchall":
            name = "members_list.php" if "id=" in self.path else "manage_members.php"
            self._send(302, location=name)
        elif path in TARGETS:
            self._send(302, location="index.php" if MODE == "patched" else TARGETS[path])
        else:
            self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
