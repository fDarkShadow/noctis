#!/usr/bin/env python3
"""TitanNit web control, after titan/httpd.h webgetcommand: vuln evaluates `echo X$((a*b))Y`, auth asks for
the web password, reflect only repeats the command. No command is ever executed."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("TITANNIT_MODE", "auth")


class Handler(BaseHTTPRequestHandler):
    server_version = "titan"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        prefix = "/query?getcommand=&cmd="
        if MODE == "auth":
            return self._send(401, "", (("WWW-Authenticate", 'Basic realm="Contol Panel"'),))
        if not self.path.startswith(prefix):
            return self._send(404, "<title>Error 404</title>")
        cmd = unquote(self.path[len(prefix):]).replace("+", " ")
        out = ""
        m = re.fullmatch(r"echo (\w*)\$\(\((\d+)\*(\d+)\)\)(\w*)", cmd)
        if MODE == "vuln" and m:
            out = m[1] + str(int(m[2]) * int(m[3])) + m[4] + "<br>\n"
        self._send(200, f"<html><body><center><br><h1>{cmd}</h1><br><br>{out}</center></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
