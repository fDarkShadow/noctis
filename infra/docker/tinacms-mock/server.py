#!/usr/bin/env python3
"""TinaCMS GraphQL mock, replies copied from @tinacms/cli 2.2.0 (graphql 2.2.1 / 2.2.2); other = an unrelated GraphQL API."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TINA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path != "/graphql":
            return self._send(404, "Not found")
        query = req.get("query", "")
        if MODE == "other":
            out = {"errors": [{"message": 'Cannot query field "collections" on type "Query".'}]}
        elif "collections" in query:
            out = {"data": {"collections": [{"name": "post", "format": "md"}]}}
        elif "document(" in query:
            path = req.get("variables", {}).get("p", "")
            if MODE == "patched" and ".." in path.replace("\\", "/").split("/"):
                msg = "Invalid path: path escapes the collection directory"
            else:
                msg = "Unable to find record content/posts/" + path
            out = {"errors": [{"message": msg, "path": ["document"]}], "data": None}
        else:
            out = {"errors": [{"message": "Unknown query"}]}
        self._send(200, json.dumps(out, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
