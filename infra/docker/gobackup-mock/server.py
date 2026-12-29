#!/usr/bin/env python3
"""GoBackup mock (CVE-2026-160854). GOBACKUP_MODE: vuln (open API, local storage), patched (web password set),
remote (open API, storage that cannot list: version only), catchall (every path answers with a passwd listing)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GOBACKUP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj=None):
        body = b"" if obj is None else json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            self._send(200, {"files": [{"filename": "passwd", "size": 1}]})
        elif url.path == "/status":
            self._send(200, {"message": "GoBackup is running.", "version": "3.1.2"})
        elif MODE == "patched":
            self._send(401)
        elif url.path == "/api/config":
            self._send(200, {"models": {"daily db": {"description": "", "schedule_info": "disabled"}}})
        elif url.path == "/api/list" and query.get("model") == ["daily db"]:
            parent = query.get("parent", ["/"])[0]
            if MODE == "remote":
                self._send(200, {"files": []})
            elif parent.startswith("../") and parent.endswith("/etc"):
                self._send(200, {"files": [{"filename": "hosts", "size": 174}, {"filename": "passwd", "size": 2792}]})
            elif parent == "/":
                self._send(200, {"files": []})
            else:
                self._send(500, {"message": "Error #01: open: no such file or directory\n"})
        else:
            self._send(404, {"message": "not found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
