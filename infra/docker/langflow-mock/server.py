#!/usr/bin/env python3
import json, os, re, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LANGFLOW_MODE", "patched")
VULN_MODE = MODE == "vuln"

# Honeypot / tarpit mode (TN): every request gets 200 with /etc/passwd + win.ini
# content, so a feed that takes passwd content as its proof would fire here.
HONEYPOT_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "; for 16-bit app support\n[fonts]\n[extensions]\n"
)

# The feed's decorator raises Exception('NOCTIS'+str(A+B)); the vuln mock
# computes the sum as Langflow's exec() would (no code is run).
ARITH_RE = re.compile(r"raise Exception\('NOCTIS'\+str\((\d+)\+(\d+)\)\)")



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length > 0 else b""

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self._read_body()
        if MODE == "passwd":
            self._send(200, HONEYPOT_BODY, "text/plain")
        elif self.path == "/api/v1/validate/code":
            if VULN_MODE:
                try:
                    code = json.loads(body).get("code", "")
                except (ValueError, AttributeError):
                    code = ""
                m = ARITH_RE.search(code)
                errors = [f"NOCTIS{int(m.group(1)) + int(m.group(2))}"] if m else []
                # Langflow < 1.3.0 validate_code() reply shape.
                self._send(200, json.dumps({"imports": {"errors": []},
                                            "function": {"errors": errors}}))
            else:
                self._send(401, '{"detail": "Unauthorized"}')
        else:
            self._send(404, '{"detail": "Not Found"}')

    def do_GET(self):
        if MODE == "passwd":
            self._send(200, HONEYPOT_BODY, "text/plain")
        else:
            self._send(404, '{"detail": "Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
