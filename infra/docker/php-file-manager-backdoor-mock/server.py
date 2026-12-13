#!/usr/bin/env python3
"""PHP File Manager backdoor mock. PF_MODE: vuln (built-in account accepted, under /filemanager), patched (never),
open (any login accepted -> random-credentials control suppresses)."""
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("PF_MODE", "patched")
BACKDOOR = ("****__DO_NOT_REMOVE_THIS_ENTRY__****", "travan44")
SESSIONS = set()

LOGIN = (b'<html><body><form method="post" enctype="multipart/form-data">'
         b'<input name="input_username"><input type="password" name="input_password"><input type="image" name="logsub"></form></body></html>')
HOME = b'<html><body>Files <a href="/index.php?&amp;action=logout">Logout</a></body></html>'


def field(body, name):
    m = re.search(rb'name="%s"\r\n\r\n(.*?)\r\n--' % name.encode(), body, re.S)
    return m.group(1).decode(errors="replace") if m else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", cookie=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", "PHPSESSID=%s; path=/" % cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        m = re.search(r"PHPSESSID=([0-9a-f]+)", self.headers.get("Cookie") or "")
        return m.group(1) if m else ""

    def do_GET(self):
        if urlsplit(self.path).path != "/filemanager/index.php":
            return self._send(404, b"Not found")
        sid = self._sid()
        if sid in SESSIONS:
            return self._send(200, HOME)
        self._send(200, LOGIN, cookie=secrets.token_hex(8))

    def do_POST(self):
        if urlsplit(self.path).path != "/filemanager/index.php":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        ok = False
        if MODE == "open":
            ok = True
        elif MODE == "vuln":
            ok = (field(body, "input_username"), field(body, "input_password")) == BACKDOOR
        sid = self._sid()
        if ok and sid:
            SESSIONS.add(sid)
            return self._send(200, HOME)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
