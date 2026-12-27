#!/usr/bin/env python3
# Bazarr backup download (vuln: 1.5.x prefix check, patched: 1.6.3 component check).
# BAZARR_MODE=other is not Bazarr, basic requires a login, error500 fails on every download.
# No file is ever read.
import os
import posixpath
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BAZARR_MODE", "patched")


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
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        if MODE == "other":
            self._send(200, "<html><title>Welcome</title></html>", "text/html")
        elif MODE == "basic":
            self._send(401, "Unauthorized")
        elif path == "/":
            self._send(200, "<!DOCTYPE html><html><head><title>Bazarr</title></head></html>", "text/html")
        elif path.startswith("/system/backup/download/"):
            folder = "/config/backup"
            full = posixpath.normpath(posixpath.join(folder, path[len("/system/backup/download/"):]))
            inside = full.startswith(folder) if MODE != "patched" else full.startswith(folder + "/")
            if MODE == "error500" or (MODE == "vuln" and inside):
                self._send(500, "<h1>Internal Server Error</h1>", "text/html")
            else:
                self._send(404, "")
        else:
            self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
