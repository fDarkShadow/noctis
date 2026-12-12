#!/usr/bin/env python3
"""D-Link DIR-816 A2 /goform/SystemCommand command injection mock.

The mock never runs a shell: for `command=sleep N` it just waits N seconds (capped), as the shell would.

DIR816CMD_MODE:
  vuln     /dir_login.asp serves a tokenid; SystemCommand runs `sleep N` (replies after N seconds)
  patched  SystemCommand ignores the command and answers at once
  slow     honeypot: every SystemCommand request takes 3 s whatever the command
  notoken  like vuln but the login page carries no tokenid
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DIR816CMD_MODE", "patched")
TOKEN = "a1b2c3d4"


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
        path = self.path.split("?")[0]
        if path == "/dir_login.asp":
            tok = "" if MODE == "notoken" else '<input type="hidden" name="tokenid" value="%s">' % TOKEN
            self._send(200, "<html><body><form>%s</form></body></html>" % tok)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        params = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if self.path.split("?")[0] != "/goform/SystemCommand":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        if params.get("tokenid", [""])[0] != TOKEN:
            self._send(200, "<html><body>invalid token</body></html>")
            return
        if MODE == "slow":
            time.sleep(3)
        elif MODE in ("vuln", "notoken"):
            m = re.match(r"^sleep (\d+)$", params.get("command", [""])[0])
            if m:
                time.sleep(min(int(m.group(1)), 10))
        self._send(200, "<html><body>ok</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
