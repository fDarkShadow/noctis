#!/usr/bin/env python3
# Mock for CVE-2010-3488 — QuickShare File Server "..." directory traversal
# (reconstructed from the advisory: a request path with "..." / ".." components
# is resolved against the host file system without staying in the share).
# QS_MODE: vuln | patched (rejects "..." / ".." with 404) | blanket (passwd on
#   every request) | honeypot (fake passwd for any path ENDING in etc/passwd)
# QS_FILE: passwd (default) | winini | bootini  — which system file exists
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("QS_MODE", "patched")
WHICH = os.environ.get("QS_FILE", "passwd")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\n[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows XP\" /fastdetect\r\n"
FILES = {
    "passwd": {"etc/passwd": PASSWD},
    "winini": {"windows/win.ini": WIN_INI},
    "bootini": {"boot.ini": BOOT_INI},
}[WHICH]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0].lower()
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE == "honeypot":
            self._send(200, PASSWD if path.endswith("etc/passwd") else "")
        elif MODE != "vuln":
            self._send(404, "Not found")
        else:
            segs = path.split("/")
            if "..." not in segs:
                self._send(404, "Not found")
                return
            name = "/".join(s for s in segs if s not in ("", ".", "..", "..."))
            body = FILES.get(name)
            if body is None:
                self._send(404, "Not found")
            else:
                self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
