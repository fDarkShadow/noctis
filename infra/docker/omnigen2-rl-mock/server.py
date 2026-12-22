#!/usr/bin/env python3
"""OmniGen2-RL reward server mock (CVE-2026-25873). Nothing is ever unpickled.

OMNIGEN_MODE: vuln (the real server's error reply for the probe: the int() parse error holding the
computed product), patched (JSON parser), echo (reflects the body), other (unrelated 400).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OMNIGEN_MODE", "patched")
PROBE = re.compile(rb"^cbuiltins\neval\n\(S'int\(\"NOCTIS%d\"%\((\d+)\*(\d+)\)\)'\ntR\.$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "echo":
            return self._send(400, {"error": "invalid literal for int() with base 10: " + body.decode("latin-1")})
        m = PROBE.match(body)
        if MODE == "vuln" and m:
            val = "NOCTIS%d" % (int(m[1]) * int(m[2]))
            return self._send(400, {"error": "Failed to parse request data",
                                    "details": "invalid literal for int() with base 10: '%s'" % val})
        if MODE == "other":
            return self._send(400, {"error": "Bad request"})
        self._send(400, {"error": "Failed to parse request data",
                         "details": "Expecting value: line 1 column 1 (char 0)"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
