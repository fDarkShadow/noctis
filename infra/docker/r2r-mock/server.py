#!/usr/bin/env python3
import hashlib
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("R2R_MODE", "patched") == "vuln"
# "auth" answers 401 to anonymous requests; "echo" reflects request bodies; "other" is another product.
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/v3/health" and VARIANT != "other":
            return self._json(200, {"results": {"message": "ok"}})
        self._json(404, {"detail": "Not Found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if VARIANT == "other":
            return self._json(404, {"detail": "Not Found"})
        if VARIANT == "auth":
            return self._json(401, {"message": "No credentials provided.", "error_type": "R2RException"})
        if VARIANT == "echo":
            return self._json(500, {"error": "Failed to create index: invalid input syntax for type integer / does not exist: " + raw.decode(errors="replace")})
        try:
            req = json.loads(raw)
        except ValueError:
            return self._json(422, {"detail": "bad json"})
        if self.path == "/v3/indices":
            name = req.get("config", {}).get("index_name", "")
            m = re.search(r" ON ([A-Za-z0-9_]+) ", name)
            if VULN_MODE and m:
                err = '500: Error during vector index creation: Failed to create index: relation "%s" does not exist' % m.group(1).lower()
                return self._json(500, {"detail": {"message": "An error '%s' occurred during create_index" % err, "error": err, "error_type": "HTTPException"}})
            return self._json(400, {"detail": {"message": "Invalid index name"}})
        if self.path == "/v3/retrieval/search":
            keys = " ".join(req.get("search_settings", {}).get("filters", {}))
            m = re.search(r"CAST\(md5\('([^']*)'\) AS int\)", keys)
            if VULN_MODE and m:
                err = 'invalid input syntax for type integer: "%s"' % hashlib.md5(m.group(1).encode()).hexdigest()
                return self._json(500, {"detail": {"message": "An error '%s' occurred during search_app" % err, "error": err, "error_type": "InvalidTextRepresentationError"}})
            return self._json(200, {"results": {"chunk_search_results": []}})
        self._json(404, {"detail": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
