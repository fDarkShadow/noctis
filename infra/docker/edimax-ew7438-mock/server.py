#!/usr/bin/env python3
"""Edimax EW-7438RPn-v3 Mini mock (CVE-2020-37125, /goform/mp command injection).

EDIMAX_MODE  vuln      setup mode: /goform/mp runs "|| <command>" and returns its output
             factory   unsetup mode: same, behind the factory password admin:1234
             blind     runs the command but returns nothing (only a callback can tell)
             patched   /goform/mp accepts the request and runs nothing
             echo      reflects the request body without running it
             other     the vuln behaviour on a web server that is not the device's
Only "echo NCT$((a*b))" and "busybox wget -O /dev/null <url>" are emulated.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("EDIMAX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx" if MODE == "other" else "Boa/0.94.14rc21"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(302, "", [("Location", "/index.asp")])

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/goform/mp":
            return self._send(404, "Not found")
        if MODE == "factory" and self.headers.get("Authorization") != "Basic YWRtaW46MTIzNA==":
            return self._send(401, "", [("WWW-Authenticate", 'Basic realm="Default Name:admin Password:1234"')])
        if MODE == "echo":
            return self._send(200, raw)
        if MODE == "patched":
            return self._send(200, "")
        command = parse_qs(raw).get("command", [""])[0]
        out = ""
        echo = re.fullmatch(r"\|\| echo NCT\$\(\((\d+)\*(\d+)\)\)", command)
        fetch = re.fullmatch(r"\|\| busybox wget -O /dev/null (http://\S+)", command)
        if echo and MODE != "blind":
            out = "NCT%d\n" % (int(echo.group(1)) * int(echo.group(2)))
        if fetch:
            try:
                urllib.request.urlopen(fetch.group(1), timeout=5).read()
            except OSError:
                pass
        self._send(200, out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
