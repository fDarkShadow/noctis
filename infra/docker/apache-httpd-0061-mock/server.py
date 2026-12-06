#!/usr/bin/env python3
# Mock for CVE-2002-0061 — Apache for Win32 < 1.3.24 / 2.0.x < 2.0.34-beta:
# the query string of a .bat CGI script reaches cmd.exe unfiltered.
#
# APACHE_MODE
#   vuln    : /cgi-bin/test-cgi.bat?|<cmd> runs <cmd> in an emulated cmd.exe
#             ("echo", "echo text", "set /a a*b"); output in the 500 page, as
#             the real server answers a script that sends no CGI headers.
#   noset   : like vuln, but the shell has no "set /a" (Windows 9x) — only the
#             "?|echo" fallback fires.
#   patched : the pipe is filtered (403).
#   decoy   : answers every request with "ECHO is on." — the control must
#             suppress it.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("APACHE_MODE", "patched")
SERVER = "Apache/2.0.32 (Win32)" if MODE != "patched" else "Apache/2.0.45 (Win32)"

PAGE = "<html><head><title>500 Internal Server Error</title></head><body><h1>Internal Server Error</h1><pre>%s</pre></body></html>\r\n"
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\r\n"


def shell(cmd):
    cmd = cmd.strip()
    if cmd.lower() == "echo":
        return "ECHO is on."
    if cmd.lower().startswith("echo "):
        return cmd[5:]
    m = re.fullmatch(r"set /a (\d+)\*(\d+)", cmd, re.I)
    if m and MODE != "noset":
        return str(int(m.group(1)) * int(m.group(2)))
    return "'%s' is not recognized as an internal or external command," % cmd.split(" ")[0]


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = SERVER

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "decoy":
            return self._send(500, PAGE % "ECHO is on.")
        if path == "/cgi-bin/test-cgi.bat":
            if MODE in ("vuln", "noset") and query.startswith("|"):
                return self._send(500, PAGE % shell(unquote_plus(query[1:])))
            if MODE == "patched" and "|" in query:
                return self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
            return self._send(500, PAGE % "")
        return self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
