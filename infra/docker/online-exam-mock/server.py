#!/usr/bin/env python3
"""CVE-2024-40480: vuln, patched (login redirect), other (another admin dashboard)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EXAM_MODE", "patched")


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
        if self.path != "/OnlineExam/admin/dashboard.php":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, "<a class='navbar-brand'>Questionnaire</a><table><tr><th>Id</th><th>Name</th>"
                "<th><b>Collage</b></th><th>Email</th><th>Mobile</th></tr><tr><td>1</td><td>abc</td><td>juet</td>"
                "<td>abc@example.com</td><td><a href='update.php?uemail=abc@example.com'>x</a></td></tr></table>")
        if MODE == "other":
            return self._send(200, "<h1>Dashboard</h1><table><tr><th>Name</th><th>Email</th></tr></table>")
        return self._send(302, "", extra=[("Location", "../index.php")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
