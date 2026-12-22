#!/usr/bin/env python3
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln: legacy guest order 3 comes back unmasked; patched: masked.
# vuln_branch: unfixed 3.19 with no legacy order; patched_new: fixed, no legacy order;
# patched_unicode: masked address starting with a non-ASCII letter (\\u escaped);
# other: a GraphQL API that is not Saleor but answers with an email.
MODE = os.environ.get("SALEOR_MODE", "patched")
EMAIL = {"vuln": "jane.doe@example.com", "patched": "j...@example.com"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "{}")

    def do_POST(self):
        query = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if self.path != "/graphql/":
            return self._send(404, "{}")
        cost = {"cost": {"requestedQueryCost": 1, "maximumAvailable": 50000}}
        if "schemaVersion" in query:
            if MODE == "other":
                return self._send(200, json.dumps({"data": {"shop": {"schemaVersion": "3.22"}}}))
            version = "3.19" if MODE == "vuln_branch" else "3.22"
            return self._send(200, json.dumps({"data": {"shop": {"schemaVersion": version}}, "extensions": cost}))
        data = {}
        for alias, raw in re.findall(r'(\w+):order\(id:\\?"([^"\\]+)', query):
            number = base64.b64decode(raw).decode().split(":")[1]
            email = EMAIL.get(MODE)
            if MODE == "patched_unicode":
                email = "\u00e9...@example.com"
            if MODE == "other":
                email = "jane.doe@example.com"
            data[alias] = {"userEmail": email} if email and number == "3" else None
        self._send(200, json.dumps({"data": data, "extensions": cost}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
