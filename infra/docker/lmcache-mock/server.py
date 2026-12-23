#!/usr/bin/env python3
"""LMCache HTTP API mock: POST /run_script (vuln runs the script's arithmetic, patched answers 404)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LMCACHE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, '{"detail":"Not Found"}', "application/json")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if self.path == "/run_script" and MODE == "echo":
            self._send(200, data)
        elif self.path == "/run_script" and MODE == "vuln":
            m = re.search(r'result = "NOCTIS" \+ str\((\d+) \* (\d+)\)', data)
            if 'name="script"' not in data:
                self._send(400, "No script file provided")
            else:
                self._send(200, "NOCTIS%d" % (int(m[1]) * int(m[2])) if m else "Script executed successfully")
        elif self.path == "/run_script":
            self._send(404, "The /run_script API is disabled. It executes caller-supplied code in-process, so it is off by default.")
        else:
            self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
