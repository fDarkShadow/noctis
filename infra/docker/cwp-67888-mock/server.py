#!/usr/bin/env python3
"""CWP admin panel mock for CVE-2025-67888 (/admin/index.php?api=1&key=$(cmd)).

The vulnerable mode emulates the shell step for the two payload shapes the test
sends, without running a shell: `sleep N` sleeps, and a curl URL, rebuilt as sh
would (empty `$()` removed), is fetched. Other modes: patched (also a panel
without Softaculous/SitePad), slow (every API call takes 6 s), other (not CWP,
but executes like the vulnerable mode, so only the product gate protects it).
"""
import os
import re
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("CWP_MODE", "patched")
LOGIN = ("<!DOCTYPE html><html><head><title>Login | CentOS Web Panel</title></head>"
         "<body><form method=\"post\"><input name=\"username\"></form></body></html>")


def _emulate(value):
    if not (value.startswith("$(") and value.endswith(")")):
        return
    cmd = value[2:-1].replace("$()", "")
    m = re.match(r"sleep (\d+)$", cmd)
    if m:
        time.sleep(min(int(m.group(1)), 15))
    m = re.match(r"curl [^|]*?(https?://[^\s|;&)]+)", cmd)
    if m:
        try:
            urllib.request.urlopen(m.group(1), timeout=5)
        except Exception:
            pass


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx" if MODE == "other" else "cwpsrv"
    sys_version = ""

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
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        if url.path == "/login/index.php":
            page = "<title>Welcome</title>" if MODE == "other" else LOGIN
            return self._send(200, page)
        if url.path != "/admin/index.php":
            return self._send(404, "Not found")
        if "api" in query:
            if MODE in ("vuln", "other"):
                _emulate(query.get("key", [""])[0])
            elif MODE == "slow":
                time.sleep(6)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
