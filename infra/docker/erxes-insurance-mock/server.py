#!/usr/bin/env python3
"""erxes GraphQL gateway, insurance contract template update (CVE-2026-134826)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln: 3.4.7 at /graphql | proxied: the same under /gateway | patched: 3.4.14, plugin removed
# auth: the mutation asks for a login | echo: returns the request it received
MODE = os.environ.get("ERXES_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, raw)
        if self.path != ("/gateway/graphql" if MODE == "proxied" else "/graphql"):
            return self._send(404, "{}")
        if MODE == "patched":
            message = 'Cannot query field "updateContractTemplate" on type "Mutation".'
        elif MODE == "auth":
            message = "Login required"
        elif MODE == "vuln":
            message = 'Cast to ObjectId failed for value "noctis" (type string) at path "_id" for model "insurance_contract_templates"'
        else:
            message = "Cannot return null for non-nullable field Mutation.updateContractTemplate."
        self._send(200, json.dumps({"errors": [{"message": message, "path": ["updateContractTemplate"]}], "data": None}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
