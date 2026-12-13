#!/usr/bin/env python3
# Mock for CVE-2015-3271 — Apache Tika server < 1.10: PUT /tika with a "fileUrl: file:///..."
# header returns the text of the named local file.
#
# TIKA_MODE
#   vuln     : file:///etc/passwd and file:///c:/windows/win.ini return their content;
#              any other file URL → empty 200.
#   vuln_win : Windows host — only file:///c:/windows/win.ini is served.
#   patched  : the fileUrl header is ignored (empty body → 200 with no text).
#   blanket  : prints a passwd file for every PUT — the control must keep it clean.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TIKA_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/tika":
            self._send(200, "This is Tika Server. Please PUT\n")
        else:
            self._send(404, "Not found")

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        if self.path != "/tika":
            self._send(404, "Not found")
            return
        url = self.headers.get("fileUrl", "")
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE == "vuln" and url == "file:///etc/passwd":
            self._send(200, PASSWD)
        elif MODE in ("vuln", "vuln_win") and url.lower() == "file:///c:/windows/win.ini":
            self._send(200, WININI)
        else:
            self._send(200, "")

    def do_POST(self):
        self.do_PUT()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
