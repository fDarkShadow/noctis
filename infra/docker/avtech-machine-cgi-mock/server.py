#!/usr/bin/env python3
"""AVTECH Machine.cgi get_capability mock (no CVE).

AVTECH_MODE
  vuln      /cgi-bin/nobody/Machine.cgi?action=get_capability returns the capability list without login
  patched   the same URL asks for authentication (401)
  catchall  every path returns the capability text (the control path must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AVTECH_MODE", "patched")
CAP = (
    "MACAddress=00:0E:53:12:34:56\nProduct.Type=DVR\nFirmware.Version=1017-1003-1009-1003\n"
    "Audio.DownloadFormat=G711\nVideo.Channels=4\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "catchall":
            self._send(200, CAP)
        elif path == "/cgi-bin/nobody/Machine.cgi" and query == "action=get_capability":
            if MODE == "vuln":
                self._send(200, CAP)
            else:
                self._send(401, "Unauthorized", [("WWW-Authenticate", 'Basic realm="DVR"')])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
