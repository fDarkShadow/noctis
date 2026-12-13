#!/usr/bin/env python3
# Mock for CVE-2005-0788 / CVE-2005-0789 — LimeWire built-in Gnutella HTTP server
# serving system files below /gnutella/res/.
#
# LIMEWIRE_MODE
#   vuln    : /gnutella/res/<abs path> returns the file; Server: LimeWire/4.8.1.
#   patched : /gnutella/res/ answers 404.
#   nolw    : vulnerable behaviour but no LimeWire Server header (feed must not run).
#   blanket : every request answers a file (tarpit) — the control request must stop a report.
# LIMEWIRE_OS
#   linux (default) : /etc/passwd.   windows : C:\windows\win.ini.   bootini : C:\boot.ini
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LIMEWIRE_MODE", "patched")
OS = os.environ.get("LIMEWIRE_OS", "linux")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
FILES = {
    "linux": {"/etc/passwd": PASSWD},
    "windows": {"/windows/win.ini": WIN_INI},
    "bootini": {"/boot.ini": BOOT_INI},
}[OS]


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = "LimeWire/4.8.1" if MODE != "nolw" else "httpd"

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
        if MODE == "blanket":
            return self._send(200, PASSWD)
        prefix = "/gnutella/res/"
        if MODE in ("vuln", "nolw") and self.path.startswith(prefix):
            rest = self.path[len(prefix):]
            if rest[:2].upper() == "C:":
                rest = rest[2:]
            rest = rest.replace("\\", "/")
            if not rest.startswith("/"):
                rest = "/" + rest
            rest = "/" + rest.lstrip("/")
            body = FILES.get(rest.lower())
            if body is not None:
                return self._send(200, body)
        self._send(404, "Not Found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
