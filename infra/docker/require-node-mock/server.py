#!/usr/bin/env python3
"""require-node module path traversal (CVE-2019-25787).

REQUIRENODE_MODE=vuln        : 2.0.x, any ../ module name reaches require()
REQUIRENODE_MODE=vuln_folder : 1.3.x, the name must start with the module folder (/srv/)
REQUIRENODE_MODE=vuln_alias  : 2.0.x with base {api: dir}, the name must start with api/
REQUIRENODE_MODE=patched     : 2.0.4, ../ refused
REQUIRENODE_MODE=echo        : the request body is reflected
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("REQUIRENODE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")

    def do_POST(self):
        raw = self._body()
        if MODE == "echo":
            self._send(200, raw, "application/json")
            return
        if not self.path.startswith("/require-node") or self.headers.get("x-require-node") is None:
            self._send(404, "Not found")
            return
        name = json.loads(raw)[0]
        if MODE == "patched" and "/../" in name:
            err = {"message": "Forbidden Module:" + name, "statusCode": 403}
        elif MODE == "vuln" or (MODE == "vuln_folder" and name.startswith("/srv/")) or (MODE == "vuln_alias" and name.startswith("api/")):
            err = {"message": "Cannot find module '/opt/app/srv" + name + "'", "code": "MODULE_NOT_FOUND"}
        else:
            err = {"message": "Not Found Module:" + name, "statusCode": 404}
        self._send(200, json.dumps([err]), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
