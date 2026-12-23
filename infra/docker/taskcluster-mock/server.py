#!/usr/bin/env python3
"""Taskcluster web-server POST /graphql and GET /__version__.

TASKCLUSTER_MODE:    vuln (100.2.0, $where filters run) | patched (100.3.0, no filter argument)
TASKCLUSTER_VARIANT: "" | denied (anonymous role grants nothing) | echo (not Taskcluster, repeats the request)
                     | providers (only the worker provider list is readable)
                     | csp (100.2.0 with CSP_ENABLED)
                     | providers_csp (same, only the provider list readable)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("TASKCLUSTER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("TASKCLUSTER_VARIANT", "")
WHERE = re.compile(r"\(function\(\)\{throw new Error\('NOCTIS'\+\((\d+)\*(\d+)\)\+'END'\)\}\)\(\)")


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
        if self.path == "/__version__" and VARIANT != "echo":
            self._send(200, json.dumps({"version": "100.2.0" if VULN else "100.3.0",
                                        "source": "https://github.com/taskcluster/taskcluster", "commit": "0000000"}))
        else:
            self._send(404, "{}")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if self.path != "/graphql":
            return self._send(404, "{}")
        if VARIANT == "echo":
            return self._send(200, json.dumps({"errors": [{"message": raw}]}))
        try:
            request = json.loads(raw)
            query, where = request["query"], request["variables"]["f"]["$where"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, json.dumps({"errors": [{"message": "Bad request"}]}))
        if not VULN:
            return self._send(400, json.dumps({"errors": [{"message": 'Unknown argument "filter" on field "Query.roles".'}]}))
        if VARIANT == "csp" or (VARIANT == "providers_csp" and "WorkerManagerProviders" in query):
            return self._send(200, json.dumps({"errors": [{"message": 'In CSP mode, sift does not support strings in "$where" condition'}], "data": None}))
        providers = "WorkerManagerProviders" in query
        if VARIANT == "denied" or (VARIANT in ("providers", "providers_csp") and not providers):
            return self._send(200, json.dumps({"errors": [{"message": "You do not have sufficient scopes.",
                                                            "code": "InsufficientScopes"}], "data": None}))
        found = WHERE.fullmatch(where)
        if not found:
            return self._send(200, json.dumps({"data": {}}))
        message = "NOCTIS%dEND" % (int(found[1]) * int(found[2]))
        self._send(200, json.dumps({"errors": [{"message": message}], "data": None}))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
