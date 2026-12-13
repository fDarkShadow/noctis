#!/usr/bin/env python3
"""SolarWinds Storage Manager LoginServlet mock. SWSM_MODE: vuln (the ' or 'bug'='bug' # login is accepted),
patched (only the real credentials log in), acceptall (every login is accepted -> random-login control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("SWSM_MODE", "patched")
LOGIN = (b"<html><head><title>SolarWinds Storage Manager</title></head><body>SolarWinds Storage Manager "
         b"<form><h2>Please >Login<</h2></form></body></html>")
LOGGED = (b"<html><body><script>statusRefresh.document.location.href = \"/jsp/EnterpriseStatusHidden.jsp\";"
          b"</script>Welcome</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/LoginServlet":
            return self._send(200, LOGIN)
        self._send(404, b"Not found")

    def do_POST(self):
        if urlsplit(self.path).path != "/LoginServlet":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"))
        user = (f.get("loginName") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and "'" in user and "#" in user):
            return self._send(200, LOGGED)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
