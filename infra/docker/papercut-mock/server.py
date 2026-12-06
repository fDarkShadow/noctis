#!/usr/bin/env python3
"""Mock PaperCut NG/MF — CVE-2023-27351 SecurityRequestFilter auth bypass.

Vuln mode: /rpc/api/rest/master/* calls suffixed with ";/keepalive" bypass the
auth filter and answer a base64 Java-serialized result (a null, as for the
unknown user the feed looks up); without the suffix they answer 401.
Patched mode: every unauthenticated RPC call answers 401.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PAPERCUT_MODE", "patched") == "vuln"

VERSION = "22.0.5" if VULN_MODE else "22.0.6"

RPC_PREFIX = "/rpc/api/rest/master/"
BYPASS_SUFFIX = ";/keepalive"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "PaperCut")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/app":
            self._send(200, f"PaperCut MF {VERSION} - Dashboard", "text/html")
            return
        self._send(404, "Not found")

    def do_POST(self):
        path = self.path  # keep the ;/keepalive suffix intact
        # drain request body
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)

        if path.startswith(RPC_PREFIX):
            # Without a session every RPC is refused, unless (vuln only) the
            # ";/keepalive" suffix fools SecurityRequestFilter. The RPC layer
            # then answers the method's result Java-serialized + base64
            # ("rO0A..."); here a null result, as for an unknown user name.
            if VULN_MODE and path.endswith(BYPASS_SUFFIX):
                self._send(200, '{"result":"rO0ABXA="}', "application/json")
            else:
                self._send(401, '{"error":"Unauthorized"}', "application/json")
            return

        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
