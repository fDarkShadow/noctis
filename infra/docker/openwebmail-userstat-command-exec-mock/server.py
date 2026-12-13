#!/usr/bin/env python3
"""Open WebMail userstat.pl command execution mock.

OWM_MODE:
  vuln     |echo <text> in loginname prints <text> (emulated in memory, nothing is executed)
  patched  loginname is validated, the page never contains the command output
  echo     honeypot: reflects the whole query string
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OWM_MODE", "patched")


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
        if MODE == "echo":
            return self._send(200, "<html>" + u.query + "</html>")
        if not u.path.endswith("/cgi-bin/openwebmail/userstat.pl"):
            return self._send(404, "Not found")
        name = parse_qs(u.query).get("loginname", [""])[0]
        if MODE == "vuln":
            m = re.search(r"\|echo\s+(.*)$", name)
            return self._send(200, "<html>" + (m.group(1) if m else "no such user") + "</html>")
        self._send(200, "<html>invalid loginname</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
