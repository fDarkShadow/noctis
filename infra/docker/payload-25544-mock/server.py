#!/usr/bin/env python3
"""Mock of the Payload REST query on a rich text field (CVE-2026-25544).

The SQL literal is modelled with a real SQLite statement.
vuln: the value is spliced into the literal (Payload < 3.73.0).
patched: a value outside the safe alphabet is refused with 400 (3.73.0).
PAYLOAD_MODE=mongo: every value is answered with a result list.
PAYLOAD_MODE=waf: any quote is answered 500, doubled or not.
"""
import json
import os
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("PAYLOAD_MODE", "patched")
SAFE = re.compile(r"^[\w @.\-+:]*$", re.ASCII)
EMPTY = {"docs": [], "hasNextPage": False, "totalDocs": 0, "totalPages": 1, "page": 1}
FAILED = {"errors": [{"message": "Something went wrong."}]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Powered-By", "Next.js, Payload")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/api/media":
            return self._send(404, {"message": "Route not found"})
        query = dict(parse_qsl(url.query, keep_blank_values=True))
        value = query.get("where[caption.children.text][equals]")
        if value is None:
            return self._send(400, {"errors": [{"message": "The following path cannot be queried"}]})
        if MODE == "mongo":
            return self._send(200, EMPTY)
        if MODE == "waf" and "'" in value:
            return self._send(500, FAILED)
        if MODE != "vuln" and not SAFE.match(value):
            return self._send(400, {"errors": [{"message": value + " is not allowed as a JSON query value"}]})
        db = sqlite3.connect(":memory:")
        try:
            db.execute("SELECT 1 WHERE 'x' = '%s'" % value)
        except sqlite3.Error:
            return self._send(500, FAILED)
        finally:
            db.close()
        return self._send(200, EMPTY)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
