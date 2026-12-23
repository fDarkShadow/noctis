#!/usr/bin/env python3
# Mock of the Cua computer-server HTTP API.
# CUA_MODE: vuln | patched (authentication required) | echo (reflects the command) | other
import json, os, re, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CUA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if self.path == "/status" and MODE != "other":
            return self._send(200, '{"status":"ok","os_type":"linux","features":["mcp"]}')
        self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        body = self._body()
        if self.path != "/cmd" or MODE == "other":
            return self._send(404, '{"detail":"Not Found"}')
        if MODE == "patched":
            return self._send(401, '{"detail":"Container name required"}')
        cmd = json.loads(body)["params"]["command"]
        out = cmd
        m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", cmd)
        if MODE == "vuln" and m:
            out = f"NOCTIS{int(m[1]) * int(m[2])}"
        reply = json.dumps({"success": True, "stdout": out + "\n", "stderr": "", "return_code": 0})
        self._send(200, f"data: {reply}\n\n", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
