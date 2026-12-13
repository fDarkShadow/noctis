#!/usr/bin/env python3
"""Lotus / HCL Domino HTTP mock — Web Server Configuration database (domcfg.nsf).

DOMINO_MODE:
  vuln      /domcfg.nsf renders the "Web Server Configuration" database for anonymous users.
  patched   /domcfg.nsf asks for credentials (401).
  catchall  every path, absent databases included, answers with the domcfg page.
  other     not Domino: nginx 404 for everything.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DOMINO_MODE", "patched")

DOMCFG = """<html>
<head><title>Web Server Configuration</title></head>
<body text="#000000" bgcolor="#FFFFFF">
<form method="post" action="/domcfg.nsf/NotesView?OpenView" name="_DominoForm">
<input type="hidden" name="__Click" value="0">
<table border="0" cellpadding="2" cellspacing="0">
<tr><td><b>Web Server Configuration</b></td></tr>
<tr><td><a href="/domcfg.nsf/Web%20Site%20Rules?OpenView">Web Site Rules</a></td></tr>
<tr><td><input type="hidden" name="_domino_name" value="domcfg.nsf"></td></tr>
</table>
</form>
</body>
</html>
"""

NOT_FOUND = """<html>
<head>
<title>Error</title></head>
<body text="#000000">
<h1>Error 404</h1>HTTP Web Server: Lotus Notes Exception - File does not exist<p>
</body>
</html>
"""

UNAUTH = """<html><head><title>Error</title></head><body text="#000000">
<h1>Error 401</h1>HTTP Web Server: You are not authorized to access this resource</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_response(self, code, message=None):
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    def _send(self, code, body, extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "nginx/1.24.0" if MODE == "other" else "Lotus-Domino")
        self.send_header("Content-Type", "text/html; charset=US-ASCII")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0].lower()
        if MODE == "other":
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        if MODE == "catchall":
            return self._send(200, DOMCFG)
        if path == "/domcfg.nsf":
            if MODE == "vuln":
                return self._send(200, DOMCFG)
            return self._send(401, UNAUTH, extra={"WWW-Authenticate": 'Basic realm="/"'})
        return self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
