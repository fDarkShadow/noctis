#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ACM_SEARCH_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    pass
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        upgrade = self.headers.get("Upgrade") == "websocket"
        genuine = upgrade and self.headers.get("Sec-WebSocket-Key")
        if self.path == "/searchapi/graphql" and MODE != "other":
            skips = upgrade if MODE in ("vuln", "nofederation") else genuine
            if skips:
                self._send(400, 'Bad Request\n{"errors":[{"message":"unable to upgrade"}],"data":null}', "text/plain")
            else:
                self._send(401, '{"message":"Request didn\'t have a valid authentication token."}\n', "text/plain")
        elif self.path == "/federated" and MODE in ("vuln", "patched"):
            self._send(405, "", "text/plain")
        else:
            self._send(404, "404 page not found\n", "text/plain")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
