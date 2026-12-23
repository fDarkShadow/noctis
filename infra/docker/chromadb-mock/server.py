#!/usr/bin/env python3
"""ChromaDB mock (CVE-2026-45829): replies of the create-collection route, copied from chromadb 1.5.9.

CHROMADB_MODE: vuln (Python server, sentence-transformers installed), no_package (Python server without it),
patched (authorization checked before the configuration is read), rust (Rust server), echo (reflects the request).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("CHROMADB_MODE", "patched")
ROUTE = "/api/v2/tenants/default_tenant/databases/default_database/collections"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != ROUTE:
            return self._send(404, {"detail": "Not Found"})
        if MODE == "patched":
            return self._send(403, {"error": "AuthError", "message": "Forbidden"})
        if MODE == "rust":
            return self._send(400, {"error": "InvalidArgumentError",
                                    "message": "Validation error: name: Expected a name containing 3-512 characters"})
        if MODE == "echo":
            return self._send(400, {"error": "InvalidArgumentError", "message": raw.decode("utf-8", "replace")})
        try:
            ef = json.loads(raw)["configuration"]["embedding_function"]
            kwargs = ef["config"]["kwargs"]
        except (ValueError, KeyError, TypeError):
            return self._send(403, {"error": "AuthError", "message": "Forbidden"})
        if MODE == "no_package":
            return self._send(400, {"error": "InvalidArgumentError",
                                    "message": "The sentence_transformers python package is not installed. "
                                               "Please install it with `pip install sentence_transformers`"})
        for key, value in kwargs.items():
            if not isinstance(value, (str, int, float, bool, list, dict, tuple)):
                return self._send(400, {"error": "InvalidArgumentError",
                                        "message": "Keyword argument %s is not a primitive type" % key})
        return self._send(403, {"error": "AuthError", "message": "Forbidden"})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
