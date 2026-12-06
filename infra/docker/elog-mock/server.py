#!/usr/bin/env python3
"""ELOG (elogd) mock — GET /?cmd=GetConfig configuration download (CVE-2019-3992).

Replies copied from real elogd builds:
  vuln    — elogd 3.1.3-7933898: the whole elogd.cfg as text/plain,
            Content-disposition: attachment; filename="export.txt"
  patched — elogd 3.1.4 git283534d: 200 text/html
            'Cloning not allowed. Set "Allow clone = 1" to enable cloning.'
The configuration below is fake (the password value is a dummy hash).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ELOG_MODE", "patched") == "vuln"
SERVER = "ELOG HTTP 3.1.3-7933898" if VULN_MODE else "ELOG HTTP 3.1.4-283534d"

CONFIG = (
    "[global]\n"
    "port = 8080\n"
    "Logbook dir = /usr/local/elog/logbooks\n"
    "SMTP host = mail.example.invalid\n"
    "\n"
    "[demo]\n"
    "Theme = default\n"
    "Comment = Demo logbook\n"
    "Attributes = Author, Type, Category, Subject\n"
    "Write password = Tk9DVElTLW1vY2s=\n"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, "Document follows" if code == 200 else None)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "Close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def version_string(self):
        return SERVER

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/" and query.lower() == "cmd=getconfig":
            if VULN_MODE:
                self._send(200, CONFIG, [
                    ("Accept-Ranges", "bytes"),
                    ("Pragma", "no-cache"),
                    ("Cache-control", "private, max-age=0, no-cache, no-store"),
                    ("Content-Type", "text/plain"),
                    ("Content-disposition", 'attachment; filename="export.txt"'),
                ])
            else:
                self._send(200, 'Cloning not allowed. Set "Allow clone = 1" to enable cloning.\r\n',
                           [("Content-Type", "text/html;charset=ISO-8859-1")])
        elif path == "/":
            self._send(302, "<html>redir</html>", [("Location", "/demo/")])
        elif path.startswith("/demo"):
            self._send(200, "<html><head><title>ELOG Logbook Selection</title></head>"
                            "<body>demo</body></html>",
                       [("Content-Type", "text/html;charset=ISO-8859-1")])
        else:
            self._send(404, "<html>Not found</html>", [("Content-Type", "text/html")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
