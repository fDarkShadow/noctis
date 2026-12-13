#!/usr/bin/env python3
"""Mock for the TVersity Media Server /geturl/ directory traversal.

TVERSITY_MODE
  vuln    : file://d:/windows/ + ext=system.ini returns system.ini ([drivers]).
  patched : /geturl/ refuses file:// URLs.
  blanket : /geturl/ answers [drivers] for every request.
"""
import os
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TVERSITY_MODE", "patched")
SYSTEM_INI = "[drivers]\r\nwave=mmdrv.dll\r\ntimer=timer.drv\r\n"
HOME = "<html><head><title>TVersity Media Server</title></head><body>TVersity</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "TVersity Media Server"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, HOME)
            return
        if not self.path.startswith("/geturl/%2e?"):
            self._send(404, "not found")
            return
        q = unquote(self.path.split("?", 1)[1])
        if MODE == "blanket":
            self._send(200, SYSTEM_INI)
        elif MODE == "vuln" and "url=file://d:/windows/&" in q and "ext=system.ini" in q:
            self._send(200, SYSTEM_INI)
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
