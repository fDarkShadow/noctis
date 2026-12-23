#!/usr/bin/env python3
"""OpenChamber mock (CVE-2026-53975, CVE-2026-53976). OPENCHAMBER_MODE: vuln, patched (1.13.0), auth (1.11.7 with a UI
password), windows (cmd shell: the arithmetic is not evaluated), other (another product), catchall (every read answers
with passwd, exec echoes the request), recent (1.13.0 without password: exec wants ?directory=)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENCHAMBER_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/api/system/info":
            if MODE == "other":
                return self._send(200, '{"version":"1.11.7"}')
            version = "1.13.0" if MODE in ("patched", "recent") else "1.11.7"
            return self._send(200, json.dumps({"openchamberVersion": version, "runtime": "web"}, separators=(",", ":")))
        if url.path == "/api/fs/read":
            if MODE == "auth":
                return self._send(401, '{"error":"Authentication required"}')
            if MODE == "patched":
                return self._send(400, '{"error":"Outside workspace file access requires a grant"}')
            path = parse_qs(url.query).get("path", [""])[0]
            if MODE == "catchall" or (MODE in ("vuln", "other") and path == "/etc/passwd"):
                return self._send(200, PASSWD, "text/plain")
            if MODE == "windows" and path == "C:/Windows/win.ini":
                return self._send(200, "; for 16-bit app support\r\n[fonts]\r\n", "text/plain")
            return self._send(404, '{"error":"File not found"}')
        self._send(404, "{}")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if urlsplit(self.path).path != "/api/fs/exec":
            return self._send(404, "{}")
        if MODE == "auth":
            return self._send(401, '{"error":"Authentication required"}')
        if MODE == "patched" or (MODE == "recent" and "directory=" not in self.path):
            return self._send(403, '{"error":"Directory parameter or active project is required"}')
        if MODE == "catchall":
            return self._send(200, raw)
        command = json.loads(raw)["commands"][0]
        m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", command)
        out = command[5:]
        if m and MODE != "windows":
            out = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, json.dumps({"status": "done", "success": True,
                                    "results": [{"command": command, "success": True, "stdout": out}]},
                                   separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
