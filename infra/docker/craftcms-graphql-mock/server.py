#!/usr/bin/env python3
"""Craft CMS public GraphQL (CVE-2026-123491): vuln (select reaches SQL), patched (ignored), private (needs a token), broken (every aliased query fails)."""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("CRAFT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        self._send(404, "Not found")

    def do_POST(self):
        query = self._body()
        if urlsplit(self.path).path != "/actions/graphql/api":
            self._send(404, "Not found")
            return
        error = '{"errors":[{"message":"Something went wrong when processing the GraphQL query.","extensions":{"category":"graphql"}}],"data":{"entries":null}}'
        if MODE == "private":
            self._send(400, '{"errors":[{"message":"Missing Authorization header"}]}', "application/json")
        elif "select:" not in query:
            self._send(200, '{"data":{"entries":[{"__typename":"post_Entry"}],"assets":[]}}', "application/json")
        elif MODE == "broken" or (MODE == "vuln" and "UNION" in query):
            self._send(200, error, "application/json")
        else:
            self._send(200, '{"data":{"entries":[{"__typename":"post_Entry"}]}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
