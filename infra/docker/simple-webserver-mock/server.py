#!/usr/bin/env python3
"""Simple Webserver (PMSoftware SWS) <= 2.3 mock — directory traversal.

Modes (SWS_MODE):
  vuln     — a request path made of "../" runs followed by windows/win.ini,
             winnt/win.ini or boot.ini answers with that file's content;
             any other path (including an absent directory) answers 404.
  patched  — every traversal answers 404.
  always   — honeypot: every request answers with win.ini content (the
             control request must stop the feed from reporting it).
Only static text is served; nothing on disk is read.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SWS_MODE", "patched")

FILES = {
    "windows/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n",
    "winnt/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n",
    "boot.ini": "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def version_string(self):
        return "PMSoftware-SWS/2.3"

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "always" and "../" in path:
            self._send(200, FILES["windows/win.ini"])
            return
        if MODE == "vuln" and path.count("../") >= 9:
            rest = path.replace("../", "").lstrip("/")
            if rest in FILES and path.lstrip("/").startswith("../"):
                self._send(200, FILES[rest])
                return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>", "text/html")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
