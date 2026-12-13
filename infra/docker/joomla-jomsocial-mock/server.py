#!/usr/bin/env python3
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote
from mocklib import serve

# JOMSOCIAL_MODE: vuln (arg4 callback is evaluated: only `echo A*B;` is honoured), patched (handler ignores arg4),
# notoken (no form token on the front page)
MODE = os.environ.get("JOMSOCIAL_MODE", "patched")
DIR = os.environ.get("JOMSOCIAL_DIR", "").rstrip("/")
TOKEN = "0123456789abcdef0123456789abcdef"
SESSION = "abcdef0123456789abcdef0123456789=sessvalue"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if self.path.split("?")[0] != (DIR + "/") :
            return self._send(404, "Not found")
        form = parse_qs(raw)
        if form.get("view") == ["frontpage"]:
            tok = '<input type="hidden" name="%s" value="1" />' % TOKEN if MODE != "notoken" else ""
            return self._send(200, "<html><body>JomSocial front page" + tok + "</body></html>",
                              {"Set-Cookie": SESSION + "; path=/"})
        if form.get("func") == ["photos,ajaxUploadAvatar"] and self.headers.get("Cookie", "").startswith(SESSION.split("=")[0]):
            if MODE == "vuln" and form.get(TOKEN) == ["1"]:
                arg4 = unquote((form.get("arg4") or [""])[0])
                m = re.search(r"base64_decode\('([A-Za-z0-9+/=]+)'\)", arg4)
                if m:
                    code = base64.b64decode(m.group(1)).decode()
                    e = re.fullmatch(r"echo (\d+)\*(\d+);", code)
                    if e:
                        return self._send(200, str(int(e.group(1)) * int(e.group(2))))
            return self._send(200, "{}")
        self._send(200, "ok")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
