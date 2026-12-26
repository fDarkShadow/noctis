#!/usr/bin/env python3
"""angular-base64-upload demo/server.php mock (CVE-2024-42640), under /bower_components/.

ABU_MODE:
  vuln     uploads are stored in memory; a stored PHP file of the test's shape is "run" (and
           deletes itself); a name in a missing directory gets the PHP warning and the echoed path
  patched  the demo folder has no server.php (0.1.21)
  noexec   uploads are stored but served back as source (PHP disabled in uploads/)
  reflect  every POST is answered with its own body (echo service, must stay clean)
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ABU_MODE", "patched")
BASE = "/bower_components/angular-base64-upload/demo/"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        name = self.path[len(BASE + "uploads/"):] if self.path.startswith(BASE + "uploads/") else None
        if name not in FILES:
            return self._send(404, "Not found")
        src = FILES[name]
        m = re.search(r"echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\);", src)
        if MODE == "noexec" or not m:
            return self._send(200, src, "text/plain")
        del FILES[name]
        self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        if MODE == "reflect":
            return self._send(200, raw, "application/json")
        if MODE == "patched" or self.path != BASE + "server.php":
            return self._send(404, "Not found")
        import base64
        req = json.loads(raw or b"{}")
        name = req.get("filename", "")
        if "/" in name:
            return self._send(200, "<br />\n<b>Warning</b>:  fopen(uploads/%s): failed to open stream in <b>demo/server.php</b><br />\nuploads/%s" % (name, name))
        FILES[name] = base64.b64decode(req.get("base64", "")).decode("utf-8", "replace")
        self._send(200, "uploads/" + name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
