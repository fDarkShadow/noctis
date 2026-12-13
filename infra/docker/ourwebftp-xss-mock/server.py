#!/usr/bin/env python3
"""OurWebFTP login form ftp_host XSS mock.

OWFTP_MODE:
  vuln     POST <OWFTP_DIR>/index.php writes the decoded ftp_host unencoded into the connection error message
  patched  ftp_host is HTML-encoded
  echo     every .php path writes it unencoded (control must suppress)
  nohome   like vuln but the login page lacks the application markers
OWFTP_DIR: application directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("OWFTP_MODE", "patched")
BASE = os.environ.get("OWFTP_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == BASE + "/index.php":
            if MODE == "nohome":
                page = "<html><body>Login</body></html>"
            else:
                page = ("<html><body><h1><a href=\"/\">OurWebFTP</a></h1>"
                        "<h2>Online FTP Login</h2></body></html>")
            self._send(200, page)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        host = parse_qs(self.rfile.read(n).decode("latin-1")).get("ftp_host", [""])[0]
        if MODE == "patched":
            host = html.escape(host)
        if u.path == BASE + "/index.php" or (MODE == "echo" and u.path.endswith(".php")):
            self._send(200, "<html><body><div>Unable to connect to FTP server <b>%s</b></div></body></html>" % host)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
