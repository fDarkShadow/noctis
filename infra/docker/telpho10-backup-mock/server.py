#!/usr/bin/env python3
"""Telpho10 backup mock. TP_MODE: vuln (backup.php generates the archive, served from /telpho/temp/telpho10.epb),
patched (backup.php needs a login), catchall (every path answers 200 with the archive -> random-name control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TP_MODE", "patched")
ARCHIVE = b"control.tar" + b"\x00" * 89 + b"0000644\x00" + b"\x00" * 300 + b"ustar  \x00root\x00"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?")[0]
        if MODE == "catchall":
            return self._send(200, ARCHIVE, "application/octet-stream")
        if p == "/telpho/system/backup.php":
            if MODE == "vuln":
                return self._send(200, b"<html>Backup created</html>")
            return self._send(401, b"Login required")
        if p == "/telpho/temp/telpho10.epb" and MODE == "vuln":
            return self._send(200, ARCHIVE, "application/octet-stream")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
