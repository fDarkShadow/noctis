#!/usr/bin/env python3
"""TurboGears tg2 static file middleware mock, replies taken from tg2 2.5.1 on Windows (CVE-2026-150360).

TG2_MODE: vuln, patched (encoded backslashes rejected), other (serves win.ini but is not tg2),
catchall (tg2 reply to dot segments, then win.ini for any other path).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("TG2_MODE", "patched")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _not_found(self, detail=""):
        self._send(404, "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1>\n"
                        "  The resource could not be found.<br /><br />\n%s\n</body></html>" % detail)

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        if MODE == "other":
            return self._send(200, WIN_INI, "application/octet-stream") if "win.ini" in path else self._not_found()
        if ".." in path.split("/") or "." in path.split("/"):
            return self._not_found("Out of bounds: %s" % path)
        if MODE == "catchall":
            return self._send(200, WIN_INI, "application/octet-stream")
        if "\\" in path:
            if MODE == "patched":
                return self._not_found("Out of bounds: %s" % path)
            if path.endswith("windows\\win.ini"):
                return self._send(200, WIN_INI, "application/octet-stream")
        self._not_found()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
