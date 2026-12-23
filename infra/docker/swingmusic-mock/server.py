#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SWINGMUSIC_MODE", "patched")
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><title>Welcome</title></html>", "text/html")
        if self.path == "/onboarding-data":
            exists = "false" if MODE == "empty" else "true"
            return self._send(200, '{"adminExists":%s,"onboardingComplete":true,"rootDirsSet":true,"scanMessage":""}' % exists)
        return self._send(404, '{"msg":"Not found"}')

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/auth/profile/create" or MODE == "other":
            return self._send(404, '{"msg":"Not found"}')
        if MODE == "empty":
            # No account yet: the unhashable password makes the real handler fail before storing anything.
            return self._send(500, "Internal Server Error", "text/html")
        if MODE == "patched":
            return self._send(403, '{"msg":"Only admins can do that!"}')
        return self._send(400, '{"msg":"Username and password are required"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
