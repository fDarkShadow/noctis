#!/usr/bin/env python3
# Chaskiq /graphql mock (CVE-2026-72535). The vuln reply is the one captured on
# Chaskiq 46dfdd1; the patched reply models a mutation that requires a login.
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CHASKIQ_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        req = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            # another GraphQL server: the mutation does not exist
            self._send(200, json.dumps({"errors": [{"message": "Field 'stripeCustomerPortal' doesn't exist on type 'Mutation'"}]}))
        elif self.path != "/graphql" or "stripeCustomerPortal" not in req:
            self._send(404, "Not found", "text/plain")
        elif MODE == "vuln":
            self._send(500, json.dumps({"error": {"message": "undefined method `stripe_customer_id' for nil", "backtrace": None}, "data": {}}))
        else:
            self._send(401, json.dumps({"error": {"message": "token not valid"}, "data": {}}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
