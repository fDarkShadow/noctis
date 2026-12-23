#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KERBEROS_AGENT_MODE", "patched")
FORGED = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDQ4MDAsIm9yaWdfaWF0IjoxNzY2NDQ4MDAwLCJpZCI6eyJ1c2VybmFtZSI6Im5vY3RpcyIsInBhc3N3b3JkIjoiIiwicm9sZSI6ImFkbWluIn19.ElhpOs16XVeT4C3dNvyMVgXP2sp7ajk4Ezq1Xetj2Vk"
DASHBOARD = '{"cameraOnline":false,"cloudOnline":false,"days":[],"latestEvents":[],"numberOfRecordings":0}'

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/dashboard":
            self._send(404, '{"message":"not found"}')
            return
        token = self.headers.get("Authorization", "")
        # "open": a server that answers any caller with the dashboard is not reported.
        if MODE == "open" or (MODE == "vuln" and token == "Bearer " + FORGED):
            self._send(200, DASHBOARD)
        elif token:
            self._send(401, '{"code":401,"message":"signature is invalid"}')
        else:
            self._send(401, '{"code":401,"message":"cookie token is empty"}')

if __name__ == "__main__":
    serve(Handler, HTTPServer)
