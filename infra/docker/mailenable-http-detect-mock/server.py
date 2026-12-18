#!/usr/bin/env python3
"""MailEnable web interface detection mock (no CVE).

MAILENABLE_MODE
  vuln      /Mondo/lang/sys/login.aspx serves the MailEnable login page
  vuln_dir  the login page is only served under /webmail
  banner    no login page, but Server: MailEnable-HTTP/10.0 on every reply
  patched   nothing MailEnable-like
  echo      every path returns the login page (control must suppress it)
  partial   login.aspx is a MailEnable title without the login panel
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MAILENABLE_MODE", "patched")
LOGIN = '<html><head><title>MailEnable Webmail</title></head><body><div id="login_panel">Login</div></body></html>'
PARTIAL = "<html><head><title>MailEnable Webmail</title></head><body>Welcome</body></html>"
PATH = "/Mondo/lang/sys/login.aspx"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response_only(code)
        self.send_header("Server", "MailEnable-HTTP/10.0" if MODE == "banner" else "nginx")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, LOGIN)
        if MODE == "vuln" and path == PATH:
            return self._send(200, LOGIN)
        if MODE == "vuln_dir" and path == "/webmail" + PATH:
            return self._send(200, LOGIN)
        if MODE == "partial" and path == PATH:
            return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
