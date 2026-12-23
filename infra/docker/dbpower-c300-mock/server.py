#!/usr/bin/env python3
"""DBPower C300 mock (CVE-2020-37157, configuration backup download).

DBPOWER_MODE  vuln      /tmpfs/config_backup.bin returns the gzip backup
              cgi       only /web/cgi-bin/hi3510/backup.cgi returns it
              patched   both ask for a login
              catchall  every path returns a gzip body
              other     the vuln behaviour on another web server
"""
import gzip
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DBPOWER_MODE", "patched")
BACKUP = gzip.compress(b"username=admin\npassword=noctis-mock\n")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx" if MODE == "other" else "thttpd/2.25b 29dec2003"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, data, ct="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        paths = {"vuln": ["/tmpfs/config_backup.bin"], "other": ["/tmpfs/config_backup.bin"],
                 "cgi": ["/web/cgi-bin/hi3510/backup.cgi"]}
        protected = ["/tmpfs/config_backup.bin", "/web/cgi-bin/hi3510/backup.cgi"]
        if MODE == "catchall" or self.path in paths.get(MODE, []):
            return self._send(200, BACKUP, "application/octet-stream")
        if self.path in protected:
            return self._send(401, b"Unauthorized")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
