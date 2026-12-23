#!/usr/bin/env python3
"""Prime CMS GraphQL endpoint; "patched" has the createUser authentication guard restored."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("PRIME_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode(errors="replace")


    def do_POST(self):
        query = self._body()
        if self.path != "/prime/graphql":
            self._send(404, "Not found", "text/plain")
        elif "isOnboarding" in query:
            if VARIANT == "other":
                self._send(200, json.dumps({"errors": [{"message": "Cannot query field \"isOnboarding\""}]}))
            else:
                self._send(200, json.dumps({"data": {"isOnboarding": False}}))
        elif "createUser" in query:
            message = "Username or Email is required" if VULN else "No authentication"
            # MOCK_VARIANT=scalar: accounts 0.19, createUser returns an ID and takes no selection
            selected = "userId" in query
            if selected == (VARIANT == "scalar"):
                self._send(400, json.dumps({"errors": [{"message": "Invalid selection set on createUser"}]}))
                return
            self._send(200, json.dumps({"errors": [{"message": message}], "data": {"createUser": None}}))
        else:
            self._send(400, "Bad request", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
