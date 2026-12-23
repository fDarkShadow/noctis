#!/usr/bin/env python3
"""NVIDIA AIStore target mock (CVE-2026-65103)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: 4.9 target · patched: 5.0 target · nobucket: 4.9 without any bucket
# backport: 4.9 version string but the fixed name check
MODE = os.environ.get("AISTORE_MODE", "patched")
VERSION = "5.0.6b7de244" if MODE == "patched" else "4.9.a809c60d"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        what = parse_qs(url.query).get("what", [""])[0]
        if url.path != "/v1/daemon":
            return self._send(404, {"message": "not found"})
        if what == "node_status":
            return self._send(200, {"snode": {"daemon_type": "target", "daemon_id": "tMock1"},
                                    "deployment": "linux", "ais_version": VERSION})
        if what == "bmd":
            buckets = {} if MODE == "nobucket" else {"@#": {"nbk": {"provider": "ais"}}}
            return self._send(200, {"providers": {"ais": buckets}, "version": "2"})
        if what == "smap":
            return self._send(200, {"pmap": {}, "proxy_si": {"daemon_type": "proxy", "daemon_id": "pMock1"}, "tmap": {}})
        self._send(400, {"message": "unrecognized query"})

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        m = re.fullmatch(r"/v1/objects/([^/]+)/([^/]+)", url.path)
        query = parse_qs(url.query)
        if not m or "pid" not in query or "utm" not in query:
            return self._send(400, {"message": "POST(obj) is expected to be redirected"})
        name = json.loads(body).get("name", "")
        if m.group(1) != "nbk":
            return self._send(400, {"tcode": "ErrBckNotFound", "message": "bucket does not exist"})
        if MODE in ("patched", "backport") and ".." in name:
            return self._send(400, {"tcode": "errInvalidPath", "message": 'invalid object name "%s"' % name})
        self._send(404, {"tcode": "ErrNotFound",
                         "message": "t[tMock1]: ais://nbk/%s does not exist" % m.group(2)})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
