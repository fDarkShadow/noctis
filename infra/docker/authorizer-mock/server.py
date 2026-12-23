#!/usr/bin/env python3
"""Authorizer verify_email answers. Modes (AUTHORIZER_MODE): vuln (Cassandra CQL built by formatting, 2.0.0),
patched (parameterized queries, 2.0.1), sqlite (vulnerable release on another database), echo (answers every
request with the same parser error), other (an unrelated site)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AUTHORIZER_MODE", "patched")
PARSER = "invalid token: line 1:175 mismatched character '<EOF>' expecting '''"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/graphql-response+json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "404 page not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other" or self.path != "/graphql":
            return self._send(404, "404 page not found", "text/plain")
        try:
            query = json.loads(raw)["query"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, '{"errors":[{"message":"bad request"}]}')
        token = re.search(r'verify_email\(params:\{token:"([^"]*)"', query)
        if not token:
            return self._send(422, '{"errors":[{"message":"Cannot query field"}]}')
        if MODE == "echo" or (MODE == "vuln" and token.group(1).count("'") % 2):
            message = PARSER
        elif MODE == "sqlite":
            message = "invalid token: record not found"
        else:
            message = "invalid token: not found"
        self._send(200, json.dumps({"errors": [{"message": message, "path": ["verify_email"]}], "data": None},
                                   separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
