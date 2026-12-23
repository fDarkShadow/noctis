#!/usr/bin/env python3
"""FreeSMS stand-in: login page, login handler and the error message kept in the session.

FREESMS_MODE: vuln, patched (form values escaped), other (not FreeSMS but echoes the password).
FREESMS_BASE: installation directory, "/freesms" by default, empty for the web root."""
import html
import os
import re
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FREESMS_MODE", "patched")
BASE = os.environ.get("FREESMS_BASE", "/freesms")
MESSAGES = {}
COMPUTED = re.compile(r"extractvalue\(1,concat\(0x7e,0x([0-9a-f]+),(\d+)\*(\d+)\)\)")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        m = re.search(r"crc=([0-9a-f]+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else ""

    def do_GET(self):
        if urlsplit(self.path).path != BASE + "/pages/crc_login.php":
            return self._send(404, "Not found")
        msg = MESSAGES.pop(self._sid(), "")
        title = "Portal" if MODE == "other" else "[FreeSMS: Login]"
        self._send(200, f'<html><title>{title}</title><td class="error"><b>{msg}</b></td></html>')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if self.path != BASE + "/pages/crc_handler.php?method=login":
            return self._send(404, "Not found")
        password = form.get("password", "")
        msg = "Invalid username/password"
        m = COMPUTED.search(password)
        if MODE == "vuln" and m:
            value = bytes.fromhex(m.group(1)).decode() + str(int(m.group(2)) * int(m.group(3)))
            msg = f"XPATH syntax error: '~{value}'"
        elif MODE == "other":
            msg = html.escape(password)
        sid = uuid.uuid4().hex
        MESSAGES[sid] = msg
        self._send(200, '<meta http-equiv="refresh" content="0;URL=crc_login.php">',
                   (("Set-Cookie", f"crc={sid}; path=/"),))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
