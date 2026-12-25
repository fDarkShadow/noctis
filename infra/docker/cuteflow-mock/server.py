#!/usr/bin/env python3
"""CuteFlow mock: restart_circulation_values_write.php upload.

APP_MODE:   vuln or patched (the upload is refused).
APP_DIR:    web folder of the application.
APP_NOEXEC: "1" serves uploaded files as text.
APP_OTHER:  "1" is another site: no product page, no upload.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("APP_MODE", "patched") == "vuln"
BASE = os.environ.get("APP_DIR", "")
NOEXEC = os.environ.get("APP_NOEXEC") == "1"
OTHER = os.environ.get("APP_OTHER") == "1"
PAGE = '/'
PAGE_BODY = '<html><a href="http://cuteflow.org" target="_blank">CuteFlow</a></html>'
HANDLER = '/pages/restart_circulation_values_write.php'
FIELD = 'attachment1'
FOLDER = '/upload/___1/'
STORE = {}
SNIPPET = re.compile(rb"<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\); \?>")


def fields(ctype, body):
    """multipart/form-data as {name: (filename, content)}."""
    m = re.search(r"boundary=(\S+)", ctype or "")
    out = {}
    if not m:
        return out
    for part in body.split(b"--" + m.group(1).encode())[1:-1]:
        head, _, content = part[2:-2].partition(b"\r\n\r\n")
        name = re.search(rb'name="([^"]*)"', head)
        filename = re.search(rb'filename="([^"]*)"', head)
        if name:
            out[name.group(1).decode()] = (filename and filename.group(1).decode(), content)
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if not OTHER and path == BASE + PAGE:
            return self._send(200, PAGE_BODY)
        data = STORE.get(path)
        if data is None:
            return self._send(404, "Not Found")
        m = SNIPPET.fullmatch(data)
        if m and not NOEXEC:
            STORE.pop(path)
            return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
        self._send(200, data, "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        form = fields(self.headers.get("Content-Type"), self.rfile.read(length))
        if OTHER or self.path.split("?")[0] != BASE + HANDLER:
            return self._send(404, "Not Found")
        name, content = form.get(FIELD, (None, b""))
        if not VULN or not name:
            return self._send(200, "Upload refused")
        STORE[BASE + FOLDER + os.path.basename(name)] = content
        self._send(200, "OK")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
