#!/usr/bin/env python3
"""OpenSign 2.37.0 Parse cloud functions. Modes: vuln, patched, catchall."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("OPENSIGN_MODE", "patched")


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

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200, '{"result":{}}')
        m = re.match(r"^/(?:api/)?app/functions/(\w+)$", self.path)
        if not m or self.headers.get("X-Parse-Application-Id") != "opensign":
            return self._send(403, '{"error":"unauthorized"}')
        fn = m.group(1)
        replies = {
            "getcontact": (404, '{"code":101,"error":"Object not found."}'),
            "updatecontacttour": (404, '{"code":101,"error":"Object not found."}'),
            "gettenant": (200, '{"result":{}}'),
            "triggerevent": (200, '{"result":{"message":"Something went wrong!"}}'),
        }
        if fn not in replies:
            return self._send(400, json.dumps({"code": 141, "error": 'Invalid function: "%s"' % fn}))
        if MODE != "vuln":
            return self._send(400, '{"code":209,"error":"Invalid session token"}')
        self._send(*replies[fn])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
