#!/usr/bin/env python3
"""Gym Management System search page (CVE-2025-67146). Modes (GYM_MODE): vuln, patched (bound
parameter), echo (reflects the submitted name, no database), rows (always lists rows)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("GYM_MODE", "patched")
PREFIX = os.environ.get("GYM_PREFIX", "")
HEAD = ("<div class='container'><table class='table table-bordered  table-hover mt-3'><tr>"
        "<th>Gym_Id</th><th>Name</th><th>Address</th><th>Type</th><th>Update</th><th>Delete</th></tr></div>")
NONE = "<div class='alert alert-warning'><b>0 result</b></div>"
UNION = re.compile(r"' UNION SELECT 1,CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\),3,4-- -$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200 if self.path == PREFIX + "/gym_search.php" else 404, "")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        name = parse_qs(self.rfile.read(length).decode()).get("name", [""])[0]
        if self.path != PREFIX + "/gym_search.php":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, HEAD + NONE + name)
        if MODE == "rows":
            return self._send(200, HEAD + "<tr><td>GYM1</td><td>ncti42nct</td><td>x</td><td>men</td></tr>")
        found = UNION.search(name) if MODE == "vuln" else None
        if not found:
            return self._send(200, HEAD + NONE)
        left, a, b, right = found.groups()
        marker = bytes.fromhex(left).decode() + str(int(a) * int(b)) + bytes.fromhex(right).decode()
        self._send(200, HEAD + "<tr><td>1</td><td>" + marker + "</td><td>3</td><td>4</td></tr>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
